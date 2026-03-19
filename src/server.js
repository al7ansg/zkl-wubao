const express = require('express');
const multer = require('multer');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

// 中间件
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static('public'));

// 确保上传目录存在
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

// 配置 multer 存储
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        const { module, num } = req.query;
        cb(null, `${module}-engine${num}-${Date.now()}.upd`);
    }
});

// 文件过滤器 - 只允许 .upd 后缀
const fileFilter = (req, file, cb) => {
    if (path.extname(file.originalname).toLowerCase() === '.upd') {
        cb(null, true);
    } else {
        cb(new Error('只能上传 .upd 格式的文件'), false);
    }
};

const upload = multer({
    storage: storage,
    fileFilter: fileFilter,
    limits: {
        fileSize: 500 * 1024 * 1024
    }
});

// 解析 .upd 引擎文件，提取检测规则
function parseEngineRules(filePath, module) {
    try {
        const content = fs.readFileSync(filePath, 'utf-8');
        const rules = [];

        // 尝试 JSON 格式解析
        try {
            const data = JSON.parse(content);
            if (Array.isArray(data.rules)) {
                return data.rules;
            }
            if (Array.isArray(data)) {
                return data;
            }
            if (data.patterns || data.signatures) {
                return data.patterns || data.signatures || [];
            }
        } catch (e) {}

        // 行分隔的规则格式: pattern|type|severity|description
        const lines = content.split('\n');
        let ruleId = 1;

        for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

            const parts = trimmed.split(/[|\t]+/);
            if (parts.length >= 1 && parts[0]) {
                rules.push({
                    id: `rule_${ruleId++}`,
                    pattern: parts[0].trim(),
                    type: parts[1] ? parts[1].trim() : 'keyword',
                    severity: parts[2] ? parts[2].trim() : 'medium',
                    description: parts[3] ? parts[3].trim() : ''
                });
            }
        }

        // 如果没有解析出规则，创建一个默认规则
        if (rules.length === 0) {
            rules.push({
                id: 'rule_default',
                pattern: '.*',
                type: 'regex',
                severity: 'medium',
                description: '默认规则'
            });
        }

        return rules;
    } catch (error) {
        console.error('解析引擎规则失败:', error);
        return [{
            id: 'rule_default',
            pattern: '.*',
            type: 'regex',
            severity: 'medium',
            description: '默认规则'
        }];
    }
}

// 引擎规则存储（内存中）
const engineRules = {
    leichi: { 1: null, 2: null },
    muyun: { 1: null, 2: null },
    dongjian: { 1: null, 2: null }
};

// AI 分析核心逻辑
function performAIAnalysis(reqData, matchedRules) {
    const { method, url, headers, ip } = reqData;
    const reasons = [];
    let isFalsePositive = false;
    let confidence = 0;

    const userAgent = headers?.['User-Agent'] || '';
    const host = headers?.['Host'] || '';
    const contentType = headers?.['Content-Type'] || '';
    const signature = headers?.['X-Lark-Signature'] || '';
    const timestamp = headers?.['X-Lark-Request-Timestamp'] || '';
    const unit = headers?.['Unit'] || '';

    // 1. IP 来源分析
    const isInternalIP = /^10\./.test(ip) ||
        /^192\.168\./.test(ip) ||
        /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
        /^127\./.test(ip) ||
        !ip || ip === '未知';

    if (isInternalIP) {
        reasons.push('请求来自内网IP或未记录IP，通常为内部服务调用');
        confidence += 35;
    }

    // 2. 已知服务/回调识别
    const knownServices = [/gitlab/i, /github/i, /webhook/i, /callback/i, /lark/i, /feishu/i, /dingtalk/i, /slack/i, /jenkins/i, /api\//i];
    const isKnownService = knownServices.some(p => p.test(url) || p.test(host));

    if (isKnownService) {
        reasons.push('请求来自已知服务（GitLab/Webhook/飞书等），为正常的回调请求');
        confidence += 45;
    }

    // 3. User-Agent 分析
    const legitimateUA = [/Go-http-client/i, /curl/i, /wget/i, /Python/i, /Java/i, /Node/i, /Go/i, /GitHub-Hookshot/i, /GitLab/i];
    const isLegitimateUA = legitimateUA.some(p => p.test(userAgent));

    if (isLegitimateUA) {
        reasons.push(`User-Agent "${userAgent}" 为合法的服务客户端`);
        confidence += 30;
    }

    // 4. 签名验证
    if (signature && timestamp) {
        reasons.push('请求包含数字签名验证，为正规回调请求');
        confidence += 35;
    }

    // 5. 业务标识
    if (unit) {
        reasons.push(`请求包含业务单元标识（Unit: ${unit}），为正常业务请求`);
        confidence += 25;
    }

    // 6. HTTP 方法
    const safeMethods = ['GET', 'POST', 'HEAD', 'OPTIONS'];
    if (safeMethods.includes(method?.toUpperCase())) {
        confidence += 10;
    }

    // 7. Content-Type
    const safeContentTypes = ['application/json', 'application/x-www-form-urlencoded', 'multipart/form-data'];
    if (safeContentTypes.some(ct => contentType.includes(ct))) {
        confidence += 10;
    }

    // 8. 白名单路径
    const whitelistPaths = [/\/api\//i, /\/webhook/i, /\/callback/i, /\/oms/i, /\/gitlab/i, /\/github/i, /\/auth/i, /\/health/i];
    if (whitelistPaths.some(p => p.test(url))) {
        confidence += 20;
    }

    // 9. 规则匹配分析
    if (matchedRules.length > 0) {
        const broadRules = matchedRules.filter(r => (r.type === 'keyword' || r.type === 'string') && (r.pattern?.length || 0) <= 4);
        if (broadRules.length > 0) {
            reasons.push(`匹配了过于宽泛的规则 "${broadRules[0].pattern}"，容易产生误报`);
            confidence += 20;
        }

        const apiPatterns = [/\/api\//i, /\/v\d+\//i];
        if (apiPatterns.some(p => p.test(url))) {
            confidence += 15;
        }
    }

    // 10. 恶意特征检测
    const attackPatterns = [/(\bor\b.*\b=\b|\band\b.*\b=\b)/i, /<script/i, /javascript:/i, /\.\.\//, /union.*select/i, /drop\s+table/i, /eval\(/i];
    const hasAttackPattern = attackPatterns.some(p => p.test(url) || p.test(host) || p.test(userAgent));

    if (hasAttackPattern) {
        reasons = reasons.filter(r => !r.includes('正常'));
        confidence -= 50;
    }

    confidence = Math.max(0, Math.min(100, confidence));
    isFalsePositive = confidence >= 40;

    return {
        isFalsePositive,
        confidence,
        reasons: reasons.length > 0 ? reasons : ['未发现明显误报特征，需人工确认'],
        recommendation: isFalsePositive ? '建议：将该回调地址加入白名单' : '建议：保持当前规则配置'
    };
}

// 解析 HTTP 请求格式日志
function parseHttpRequestLog(logText) {
    const requests = [];
    const blocks = logText.split(/\n\s*\n/);

    for (const block of blocks) {
        if (!block.trim()) continue;
        const lines = block.split('\n').map(l => l.trim()).filter(l => l);
        if (lines.length < 2) continue;

        const request = { method: '', path: '', protocol: '', headers: {}, raw: block };

        const requestLine = lines[0].match(/^(\w+)\s+(\S+)\s+(HTTP\/[\d.]+)$/);
        if (requestLine) {
            request.method = requestLine[1];
            request.path = requestLine[2];
            request.protocol = requestLine[3];
        }

        for (let i = 1; i < lines.length; i++) {
            const headerMatch = lines[i].match(/^([^:]+):\s*(.*)$/);
            if (headerMatch) {
                request.headers[headerMatch[1].trim()] = headerMatch[2].trim();
            }
        }

        request.ip = request.headers['X-Real-IP'] || request.headers['X-Forwarded-For']?.split(',')[0]?.trim() || '未知';
        requests.push(request);
    }

    return requests;
}

// 分析误报
function analyzeFalsePositive(logText, module) {
    const requests = parseHttpRequestLog(logText);
    const results = [];
    const moduleRules = engineRules[module];

    for (const req of requests) {
        const { method, path: url, headers, ip } = req;

        // 查找匹配的规则
        const matchedRules = [];
        for (const version of [1, 2]) {
            const rules = moduleRules?.[version];
            if (rules && Array.isArray(rules)) {
                for (const rule of rules) {
                    const pattern = rule.pattern;
                    if (pattern && (url.includes(pattern) || headers['Host']?.includes(pattern))) {
                        try {
                            if (new RegExp(pattern, 'i').test(url) || new RegExp(pattern, 'i').test(headers['Host'] || '')) {
                                matchedRules.push(rule);
                            }
                        } catch (e) {
                            if (url.includes(pattern)) matchedRules.push(rule);
                        }
                    }
                }
            }
        }

        // AI 分析
        const aiAnalysis = performAIAnalysis({ method, url, headers, ip }, matchedRules);

        results.push({
            method,
            url,
            ip,
            headers,
            matchedRules: matchedRules.slice(0, 3),
            isFalsePositive: aiAnalysis.isFalsePositive,
            confidence: aiAnalysis.confidence,
            reasons: aiAnalysis.reasons,
            recommendation: aiAnalysis.recommendation,
            reply: aiAnalysis.isFalsePositive ?
                `经分析，该请求为误报。分析依据：${aiAnalysis.reasons.join('；')}。建议：将该回调地址加入白名单。` :
                `经分析，该请求可能为真实攻击。分析依据：${aiAnalysis.reasons.join('；')}。建议：保持当前规则配置。`
        });
    }

    const falsePositiveCount = results.filter(r => r.isFalsePositive).length;
    const truePositiveCount = results.filter(r => !r.isFalsePositive).length;

    return {
        summary: {
            total: results.length,
            falsePositive: falsePositiveCount,
            truePositive: truePositiveCount,
            probability: results.length > 0 ? Math.round(falsePositiveCount / results.length * 100) : 0
        },
        details: results
    };
}

// 首页
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// 上传引擎
app.post('/api/upload', upload.single('engine'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ success: false, message: '上传失败：只允许 .upd 格式的文件' });
    }

    const { module, num } = req.query;
    if (!module || !num) {
        return res.status(400).json({ success: false, message: '缺少模块或版本参数' });
    }

    const rules = parseEngineRules(req.file.path, module);
    engineRules[module] = engineRules[module] || {};
    engineRules[module][parseInt(num)] = rules;

    res.json({
        success: true,
        message: '引擎上传成功，规则已解析',
        data: {
            filename: req.file.filename,
            size: req.file.size,
            rulesCount: rules.length,
            rules: rules
        }
    });
});

// 获取引擎状态
app.get('/api/engines', (req, res) => {
    const status = {};
    for (const module of ['leichi', 'muyun', 'dongjian']) {
        status[module] = {
            1: engineRules[module]?.[1] ? { loaded: true, rulesCount: engineRules[module][1].length } : { loaded: false },
            2: engineRules[module]?.[2] ? { loaded: true, rulesCount: engineRules[module][2].length } : { loaded: false }
        };
    }
    res.json({ success: true, data: status });
});

// 分析 API
app.post('/api/analyze', (req, res) => {
    const { logs, module } = req.body;

    if (!logs) {
        return res.status(400).json({ success: false, message: '请提供拦截日志内容' });
    }

    if (!module) {
        return res.status(400).json({ success: false, message: '请指定分析模块' });
    }

    try {
        const result = analyzeFalsePositive(logs, module);
        res.json({ success: true, data: result });
    } catch (error) {
        console.error('分析失败:', error);
        res.status(500).json({ success: false, message: '分析过程出错: ' + error.message });
    }
});

// 错误处理
app.use((err, req, res, next) => {
    if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
            return res.status(400).json({ success: false, message: '文件大小不能超过 500MB' });
        }
        return res.status(400).json({ success: false, message: err.message });
    }
    if (err) {
        return res.status(400).json({ success: false, message: err.message });
    }
    next();
});

app.listen(PORT, () => {
    console.log(`误报分析系统已启动: http://localhost:${PORT}`);
});
