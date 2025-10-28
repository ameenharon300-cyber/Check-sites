const axios = require('axios');
const cheerio = require('cheerio');

class AdvancedVulnerabilityScanner {
    constructor(targetUrl) {
        this.target = targetUrl;
        this.vulnerabilities = [];
        this.scanResults = {};
        this.startTime = new Date();
    }

    // فحص معلومات الموقع الأساسية
    async scanBasicInfo() {
        try {
            console.log(`🔍 بدء فحص: ${this.target}`);
            
            const response = await axios.get(this.target, {
                timeout: 15000,
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
                },
                validateStatus: function (status) {
                    return status < 600; // تقبل جميع الحالات
                }
            });

            const $ = cheerio.load(response.data);
            
            // جمع المعلومات الأساسية
            this.scanResults.basicInfo = {
                url: this.target,
                statusCode: response.status,
                server: response.headers['server'] || 'غير معروف',
                poweredBy: response.headers['x-powered-by'] || 'غير معروف',
                contentType: response.headers['content-type'] || 'غير معروف',
                securityHeaders: this.checkSecurityHeaders(response.headers),
                pageTitle: $('title').text() || 'لا يوجد عنوان',
                metaDescription: $('meta[name="description"]').attr('content') || 'لا يوجد وصف',
                formsCount: $('form').length,
                inputsCount: $('input').length,
                linksCount: $('a').length,
                imagesCount: $('img').length,
                scriptsCount: $('script').length
            };

            return this.scanResults.basicInfo;
        } catch (error) {
            console.error('❌ خطأ في الفحص الأساسي:', error.message);
            return { error: error.message };
        }
    }

    // فحص رؤوس الأمان
    checkSecurityHeaders(headers) {
        const securityHeaders = {};
        const importantHeaders = [
            'x-frame-options',
            'x-content-type-options',
            'x-xss-protection',
            'strict-transport-security',
            'content-security-policy'
        ];

        importantHeaders.forEach(header => {
            securityHeaders[header] = headers[header] || 'غير موجود';
        });

        return securityHeaders;
    }

    // المسح الشامل للثغرات
    async comprehensiveScan() {
        console.log('🛡️ بدء المسح الشامل للثغرات...');
        
        await this.scanBasicInfo();
        await this.testSQLInjection();
        await this.testXSS();
        await this.testCSRF();
        await this.testDirectoryTraversal();
        await this.testSensitiveFiles();
        await this.testSSRF();
        await this.testXXE();
        await this.testCommandInjection();
        
        this.scanResults.vulnerabilities = this.vulnerabilities;
        this.scanResults.scanDuration = new Date() - this.startTime;
        this.scanResults.totalVulnerabilities = this.vulnerabilities.length;

        return this.scanResults;
    }

    // فحص ثغرات SQL Injection المتقدم
    async testSQLInjection() {
        console.log('💉 فحص ثغرات SQL Injection...');
        const payloads = [
            "'", 
            "1' OR '1'='1", 
            "'; DROP TABLE users--",
            "' UNION SELECT 1,2,3--",
            "' AND 1=1--",
            "' AND 1=2--",
            "1; SELECT * FROM users",
            "' OR 'a'='a"
        ];

        for (let payload of payloads) {
            try {
                const testUrl = `${this.target}?id=${encodeURIComponent(payload)}`;
                const response = await axios.get(testUrl, { 
                    timeout: 8000,
                    headers: {
                        'User-Agent': 'Security-Scanner/1.0'
                    }
                });

                if (this.detectSQLInjection(response)) {
                    this.vulnerabilities.push({
                        type: "SQL Injection",
                        severity: "🟥 HIGH",
                        payload: payload,
                        description: "تم اكتشاف ثغرة حقن SQL - الموقع غير محمي ضد هجمات الحقن",
                        evidence: `الاستجابة تحتوي على أخطاء قاعدة بيانات`,
                        confidence: "High",
                        url: testUrl
                    });
                    break;
                }
            } catch (error) {
                if (this.isSQLRelatedError(error)) {
                    this.vulnerabilities.push({
                        type: "SQL Injection",
                        severity: "🟥 HIGH",
                        payload: payload,
                        description: "خطأ في قاعدة البيانات يشير إلى ثغرة حقن SQL",
                        evidence: error.message,
                        confidence: "High",
                        url: this.target
                    });
                }
            }
        }
    }

    detectSQLInjection(response) {
        const sqlErrors = [
            'sql',
            'database',
            'syntax',
            'mysql',
            'postgresql',
            'ora-',
            'microsoft odbc',
            'odbc driver',
            'pdoexception',
            'pgsql',
            'pl/sql'
        ];

        const responseText = response.data.toString().toLowerCase();
        return sqlErrors.some(error => responseText.includes(error));
    }

    isSQLRelatedError(error) {
        const sqlIndicators = [
            'sql',
            'database',
            'syntax',
            'mysql',
            'postgresql'
        ];

        const errorMessage = error.message.toLowerCase();
        return sqlIndicators.some(indicator => errorMessage.includes(indicator));
    }

    // فحص ثغرات XSS المتقدم
    async testXSS() {
        console.log('🎯 فحص ثغرات XSS...');
        const xssPayloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "<body onload=alert('XSS')>",
            "<iframe src=javascript:alert('XSS')>"
        ];

        for (let payload of xssPayloads) {
            try {
                const testUrl = `${this.target}?search=${encodeURIComponent(payload)}`;
                const response = await axios.get(testUrl, { timeout: 8000 });

                if (response.data.includes(payload.replace(/</g, '&lt;').replace(/>/g, '&gt;'))) {
                    // إذا تم تحويل الأحرف الخاصة، قد يكون هناك حماية
                    continue;
                }

                if (response.data.includes(payload)) {
                    this.vulnerabilities.push({
                        type: "Cross-Site Scripting (XSS)",
                        severity: "🟧 MEDIUM",
                        payload: payload,
                        description: "ثغرة XSS محتملة - المدخلات غير معالجة بشكل آمن",
                        evidence: "المدخلات تعكس بدون تصفية مناسبة",
                        confidence: "Medium",
                        url: testUrl
                    });
                    break;
                }
            } catch (error) {
                // تجاهل الأخطاء في فحص XSS
            }
        }
    }

    // فحص ثغرات CSRF
    async testCSRF() {
        console.log('🛡️ فحص ثغرات CSRF...');
        try {
            const response = await axios.get(this.target, { timeout: 8000 });
            const $ = cheerio.load(response.data);
            const forms = $('form');

            forms.each((index, form) => {
                const token = $(form).find('input[name="_token"], input[name="csrf"], input[name="csrf_token"]');
                if (token.length === 0) {
                    this.vulnerabilities.push({
                        type: "CSRF",
                        severity: "🟧 MEDIUM",
                        description: "نموذج بدون حماية CSRF مناسبة",
                        evidence: "لا يوجد توكن CSRF في النموذج",
                        confidence: "Medium"
                    });
                }
            });
        } catch (error) {
            // تجاهل الأخطاء
        }
    }

    // فحص التنقل في الدلائل
    async testDirectoryTraversal() {
        console.log('📁 فحص ثغرات Directory Traversal...');
        const traversalPayloads = [
            "../../../../etc/passwd",
            "..\\..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
            "../../../../etc/shadow",
            "....//....//....//etc/passwd"
        ];

        for (let payload of traversalPayloads) {
            try {
                const testUrl = `${this.target}?file=${payload}`;
                const response = await axios.get(testUrl, { timeout: 8000 });

                if (this.isSensitiveFileContent(response.data)) {
                    this.vulnerabilities.push({
                        type: "Directory Traversal",
                        severity: "🟥 HIGH",
                        payload: payload,
                        description: "ثغرة Directory Traversal - يمكن الوصول لملفات النظام",
                        evidence: "تم استرداد محتوى ملف حساس",
                        confidence: "High",
                        url: testUrl
                    });
                    break;
                }
            } catch (error) {
                // تجاهل الأخطاء
            }
        }
    }

    isSensitiveFileContent(content) {
        const sensitiveIndicators = [
            'root:',
            'administrator:',
            'etc/passwd',
            'boot.ini',
            'win.ini'
        ];

        const contentStr = content.toString().toLowerCase();
        return sensitiveIndicators.some(indicator => contentStr.includes(indicator));
    }

    // فحص الملفات الحساسة
    async testSensitiveFiles() {
        console.log('🔐 فحص الملفات الحساسة...');
        const sensitiveFiles = [
            '/.env',
            '/config.php',
            '/admin.php',
            '/phpinfo.php',
            '/.git/config',
            '/backup.zip',
            '/database.sql',
            '/wp-config.php',
            '/web.config'
        ];

        for (let file of sensitiveFiles) {
            try {
                const testUrl = `${this.target}${file}`;
                const response = await axios.get(testUrl, { 
                    timeout: 5000,
                    validateStatus: null 
                });

                if (response.status === 200) {
                    this.vulnerabilities.push({
                        type: "Sensitive File Exposure",
                        severity: "🟥 HIGH",
                        description: `تم العثور على ملف حساس: ${file}`,
                        evidence: `الملف متاح للعامة: ${testUrl}`,
                        confidence: "High",
                        url: testUrl
                    });
                }
            } catch (error) {
                // تجاهل الأخطاء
            }
        }
    }

    // فحص ثغرات SSRF
    async testSSRF() {
        console.log('🌐 فحص ثغرات SSRF...');
        // يمكن إضافة فحوصات SSRF هنا
    }

    // فحص ثغرات XXE
    async testXXE() {
        console.log('📄 فحص ثغرات XXE...');
        // يمكن إضافة فحوصات XXE هنا
    }

    // فحص حقن الأوامر
    async testCommandInjection() {
        console.log('⚡ فحص ثغرات Command Injection...');
        const commandPayloads = [
            "; ls -la",
            "| dir",
            "&& whoami",
            "`id`",
            "$(uname -a)"
        ];

        for (let payload of commandPayloads) {
            try {
                const testUrl = `${this.target}?cmd=${encodeURIComponent(payload)}`;
                const response = await axios.get(testUrl, { timeout: 8000 });

                if (this.isCommandInjectionResponse(response.data)) {
                    this.vulnerabilities.push({
                        type: "Command Injection",
                        severity: "🟥 HIGH",
                        payload: payload,
                        description: "ثغرة حقن أوامر - يمكن تنفيذ أوامر نظام",
                        evidence: "استجابة تحتوي على مخرجات أوامر النظام",
                        confidence: "High",
                        url: testUrl
                    });
                    break;
                }
            } catch (error) {
                // تجاهل الأخطاء
            }
        }
    }

    isCommandInjectionResponse(content) {
        const commandOutputs = [
            'root',
            'etc',
            'bin',
            'usr',
            'linux',
            'windows',
            'system32'
        ];

        const contentStr = content.toString().toLowerCase();
        return commandOutputs.some(output => contentStr.includes(output));
    }

    // إنشاء تقرير مفصل
    generateReport() {
        const report = {
            scanSummary: {
                target: this.target,
                scanDate: this.startTime.toISOString(),
                duration: `${this.scanResults.scanDuration}ms`,
                totalVulnerabilities: this.scanResults.totalVulnerabilities
            },
            basicInfo: this.scanResults.basicInfo,
            vulnerabilities: this.vulnerabilities,
            riskLevel: this.calculateRiskLevel()
        };

        return report;
    }

    calculateRiskLevel() {
        const highCount = this.vulnerabilities.filter(v => v.severity.includes('🟥')).length;
        const mediumCount = this.vulnerabilities.filter(v => v.severity.includes('🟧')).length;

        if (highCount > 0) return "🟥 عالي الخطورة";
        if (mediumCount > 0) return "🟧 متوسط الخطورة";
        return "🟢 منخفض الخطورة";
    }
}

module.exports = AdvancedVulnerabilityScanner;