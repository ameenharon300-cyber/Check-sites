const { Telegraf, Markup } = require('telegraf');
const AdvancedVulnerabilityScanner = require('./scanner.js');
const fs = require('fs');
const path = require('path');

// تحميل الإعدادات
const config = require('./config.json');

// تهيئة البوت
const bot = new Telegraf(config.BOT_TOKEN);

// تخزين جلسات المستخدمين
const userSessions = new Map();

// 📊 إحصائيات البوت
const botStats = {
    totalScans: 0,
    vulnerabilitiesFound: 0,
    users: new Set()
};

// 🎯 أوامر البوت
bot.start((ctx) => {
    const userId = ctx.from.id;
    botStats.users.add(userId);
    
    const welcomeMessage = `
🛡️ *مرحباً بك في بوت فحص الثغرات المتقدم*

*المميزات:*
✅ فحص ثغرات SQL Injection
✅ كشف ثغرات XSS
✅ فحص الملفات الحساسة
✅ تحليل رؤوس الأمان
✅ فحص CSRF و Directory Traversal

*الأوامر المتاحة:*
/scan - فحص موقع إلكتروني
/stats - إحصائيات البوت
/help - المساعدة

*طريقة الاستخدام:*
أرسل /scan ثم الرابط الذي تريد فحصه
    `;

    ctx.replyWithMarkdown(welcomeMessage, Markup.keyboard([
        ['🔍 فحص موقع', '📊 الإحصائيات'],
        ['ℹ️ المساعدة', '🛡️ عن البوت']
    ]).resize());
});

// ℹ️ أمر المساعدة
bot.help((ctx) => {
    const helpMessage = `
*📖 دليل استخدام البوت:*

1. *فحص موقع:*
   - أرسل /scan أو انقر على "فحص موقع"
   - أرسل رابط الموقع (مثال: https://example.com)

2. *أنواع الثغرات المكتشفة:*
   - 🟥 عالي الخطورة: SQL Injection, Command Injection
   - 🟧 متوسط: XSS, CSRF, Directory Traversal
   - 🟩 منخفض: معلومات حساسة

3. *ملاحظات مهمة:*
   - استخدم البوت لأغراض أخلاقية فقط
   - احصل على إذن قبل فحص المواقع
   - المسح قد يستغرق 1-2 دقيقة

*المطور:* امين - @Gmeems
    `;
    
    ctx.replyWithMarkdown(helpMessage);
});

// 🔍 فحص المواقع
bot.command('scan', (ctx) => {
    ctx.replyWithMarkdown(
        '🔍 *أرسل رابط الموقع الذي تريد فحصه:*\n\n' +
        'مثال:\n`https://example.com`\n`http://testsite.com`'
    );
    
    // حفظ حالة المستخدم
    userSessions.set(ctx.from.id, { waitingForUrl: true });
});

// معالجة الرسائل النصية
bot.on('text', async (ctx) => {
    const userId = ctx.from.id;
    const userMessage = ctx.message.text;
    const userSession = userSessions.get(userId);

    // معالجة الأزرار
    if (userMessage === '🔍 فحص موقع') {
        ctx.replyWithMarkdown('🔍 *أرسل رابط الموقع الذي تريد فحصه:*');
        userSessions.set(userId, { waitingForUrl: true });
        return;
    }

    if (userMessage === '📊 الإحصائيات') {
        showStats(ctx);
        return;
    }

    if (userMessage === 'ℹ️ المساعدة') {
        ctx.replyWithMarkdown(`
*📞 معلومات التواصل:*
        
👨‍💻 *المطور:*  امين
🔗 *قناة التليجرام:* @Gmeems
📧 *للتواصل:* عبر البوت الرسمي

*تذكير:* استخدم الأداة لأغراض أخلاقية فقط ⚠️
        `);
        return;
    }

    if (userMessage === '🛡️ عن البوت') {
        ctx.replyWithMarkdown(`
*🛡️ بوت فحص الثغرات المتقدم*

*الإصدار:* 2.0
*التحديث:* يناير 2024
*المطور:* الهاكر الغامض شخصياً

*المميزات:*
✅ فحص شامل للمواقع
✅ كشف 10+ نوع من الثغرات
✅ تقارير مفصلة
✅ واجهة سهلة الاستخدام

*للإبلاغ عن مشاكل:* @VIP_MFM
        `);
        return;
    }

    // إذا كان المستخدم ينتظر رابط
    if (userSession && userSession.waitingForUrl) {
        await handleWebsiteScan(ctx, userMessage);
        userSessions.set(userId, { waitingForUrl: false });
    }
});

// 🔍 معالجة فحص الموقع
async function handleWebsiteScan(ctx, url) {
    try {
        // التحقق من صحة الرابط
        if (!isValidUrl(url)) {
            ctx.replyWithMarkdown('❌ *رابط غير صالح!*\n\nأرسل رابط صحيح مثل:\n`https://example.com`');
            return;
        }

        // إعلام ببدء الفحص
        const processingMsg = await ctx.replyWithMarkdown(`
🔄 *جاري فحص الموقع...*\n
🌐 *الرابط:* \`${url}\`
⏳ *قد يستغرق 1-2 دقيقة...*

*جاري التحقق من:*
✅ معلومات الموقع
✅ ثغرات SQL Injection  
✅ ثغرات XSS
✅ الملفات الحساسة
✅ رؤوس الأمان
        `);

        // إنشاء الماسح وتنفيذ الفحص
        const scanner = new AdvancedVulnerabilityScanner(url);
        const results = await scanner.comprehensiveScan();
        const report = scanner.generateReport();

        // تحديث الإحصائيات
        botStats.totalScans++;
        botStats.vulnerabilitiesFound += report.vulnerabilities.length;

        // إرسال التقرير
        await sendScanReport(ctx, report, processingMsg.message_id);
        
    } catch (error) {
        console.error('خطأ في الفحص:', error);
        ctx.replyWithMarkdown('❌ *حدث خطأ أثناء الفحص!*\n\nتأكد من:\n- صحة الرابط\n- أن الموقع متاح\n- حاول مرة أخرى');
    }
}

// 📨 إرسال التقرير
async function sendScanReport(ctx, report, processingMsgId) {
    try {
        // حذف رسالة الانتظار
        await ctx.deleteMessage(processingMsgId);

        // 📊 تقرير الملخص
        const summaryMessage = `
🛡️ *تقرير فحص الأمان*

🌐 *الموقع:* \`${report.scanSummary.target}\`
📅 *تاريخ الفحص:* ${new Date(report.scanSummary.scanDate).toLocaleString('ar-EG')}
⏱️ *مدة الفحص:* ${report.scanSummary.duration}
🔄 *عدد الثغرات:* ${report.scanSummary.totalVulnerabilities}
⚠️ *مستوى الخطورة:* ${report.riskLevel}

${generateVulnerabilitiesSummary(report.vulnerabilities)}
        `;

        await ctx.replyWithMarkdown(summaryMessage);

        // 📋 المعلومات الأساسية
        const basicInfoMessage = `
📊 *معلومات الموقع:*

🖥️ *الخادم:* ${report.basicInfo.server}
🔢 *كود الحالة:* ${report.basicInfo.statusCode}
📝 *العنوان:* ${report.basicInfo.pageTitle}
📄 *النماذج:* ${report.basicInfo.formsCount}
🔗 *الروابط:* ${report.basicInfo.linksCount}

${generateSecurityHeadersInfo(report.basicInfo.securityHeaders)}
        `;

        await ctx.replyWithMarkdown(basicInfoMessage);

        // 🚨 الثغرات المكتشفة
        if (report.vulnerabilities.length > 0) {
            for (const vuln of report.vulnerabilities) {
                const vulnMessage = `
${vuln.severity} *${vuln.type}*

📝 *الوصف:* ${vuln.description}
🔍 *الدليل:* ${vuln.evidence}
🎯 *الثقة:* ${vuln.confidence}
${vuln.payload ? `⚡ *البايلود:* \`${vuln.payload}\`` : ''}
                `;
                
                await ctx.replyWithMarkdown(vulnMessage);
                
                // تأخير بسيط بين الرسائل
                await new Promise(resolve => setTimeout(resolve, 500));
            }
        } else {
            await ctx.replyWithMarkdown('🎉 *لا توجد ثغرات خطيرة被发现!*\n\nالموقع يبدو آمناً من الثغرات الشائعة.');
        }

        // 📥 زر إعادة الفحص
        await ctx.replyWithMarkdown(
            '🔁 *هل تريد فحص موقع آخر؟*',
            Markup.inlineKeyboard([
                Markup.button.callback('🔍 فحص موقع جديد', 'new_scan')
            ])
        );

    } catch (error) {
        console.error('خطأ في إرسال التقرير:', error);
        ctx.replyWithMarkdown('❌ *حدث خطأ في إنشاء التقرير!*');
    }
}

// 📈 توليد ملخص الثغرات
function generateVulnerabilitiesSummary(vulnerabilities) {
    const high = vulnerabilities.filter(v => v.severity.includes('🟥')).length;
    const medium = vulnerabilities.filter(v => v.severity.includes('🟧')).length;
    
    return `
📈 *تفصيل الثغرات:*
🟥 عالي الخطورة: ${high}
🟧 متوسط: ${medium}
🟩 منخفض: ${vulnerabilities.length - high - medium}
    `;
}

// 🔒 معلومات رؤوس الأمان
function generateSecurityHeadersInfo(headers) {
    let securityInfo = '';
    
    for (const [header, value] of Object.entries(headers)) {
        const status = value === 'غير موجود' ? '❌' : '✅';
        securityInfo += `${status} *${header}:* ${value}\n`;
    }
    
    return `🔒 *رؤوس الأمان:*\n${securityInfo}`;
}

// 📊 عرض الإحصائيات
function showStats(ctx) {
    const statsMessage = `
📊 *إحصائيات البوت:*

👥 *المستخدمين:* ${botStats.users.size}
🔍 *عمليات الفحص:* ${botStats.totalScans}
🚨 *الثغرات المكتشفة:* ${botStats.vulnerabilitiesFound}
📅 *تشغيل منذ:* ${new Date().toLocaleString('ar-EG')}

*المطور:* امين - @Gmeems
    `;
    
    ctx.replyWithMarkdown(statsMessage);
}

// 🔄 معالجة الأزرار التفاعلية
bot.action('new_scan', (ctx) => {
    ctx.deleteMessage();
    ctx.replyWithMarkdown('🔍 *أرسل رابط الموقع الجديد للفحص:*');
    userSessions.set(ctx.from.id, { waitingForUrl: true });
});

// ✅ التحقق من صحة الرابط
function isValidUrl(string) {
    try {
        const url = new URL(string);
        return url.protocol === 'http:' || url.protocol === 'https:';
    } catch (_) {
        return false;
    }
}

// 🚀 تشغيل البوت
bot.launch().then(() => {
    console.log('🤖 بوت فحص الثغرات يعمل الآن...');
    console.log('👤 للمطور: امين');
    console.log('📞 التواصل: @Gmeems');
});

// معالجة الأخطاء
bot.catch((err, ctx) => {
    console.error(`Error for ${ctx.updateType}:`, err);
    ctx.reply('❌ حدث خطأ غير متوقع! حاول مرة أخرى.');
});

// إغلاق نظيف
process.once('SIGINT', () => bot.stop('SIGINT'));
process.once('SIGTERM', () => bot.stop('SIGTERM'));

module.exports = bot;