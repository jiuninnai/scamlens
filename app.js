// ScamLens — on-device NLP scam-message classifier (no server, no API key).
// Weighted signal model over bilingual (EN/中文) phishing & fraud patterns.
(function (global) {
'use strict';
var SIGNALS = [
{ id:'urgency', label:'Urgency pressure', weight:14, patterns:[/urgent|immediately|act now|within \d+\s*(hours?|minutes?)|expires? (today|soon)|last chance/i,/立即|马上|紧急|限时|过期|冻结|停用|最后机会/]},
{ id:'credential', label:'Asks for credentials / codes', weight:22, patterns:[/password|verification code|otp|pin code|seed phrase|private key/i,/密码|验证码|助记词|私钥|银行卡号|身份证号/]},
{ id:'money', label:'Money transfer / payment request', weight:18, patterns:[/transfer|wire|gift card|bitcoin|crypto|usdt|pay(ment)? (now|fee)/i,/转账|汇款|保证金|手续费|充值|usdt|虚拟币|刷单/]},
{ id:'link', label:'Suspicious link', weight:16, patterns:[/https?:\/\/[^\s]*(\.top|\.xyz|\.click|\.live|\.vip|bit\.ly|tinyurl|t\.co)/i,/点击链接|点此|扫码领取|长按识别/]},
{ id:'authority', label:'Impersonates authority / brand', weight:12, patterns:[/bank security|irs|police|amazon|paypal|apple support|microsoft support/i,/公安局|检察院|法院|银行客服|官方客服|快递客服|社保局/]},
{ id:'prize', label:'Too-good-to-be-true prize / profit', weight:14, patterns:[/you (won|have won)|congratulations|free iphone|guaranteed (profit|return)|double your/i,/恭喜中奖|免费领取|稳赚|高回报|日赚|躺赚|返利/]},
{ id:'secrecy', label:'Secrecy / isolation', weight:10, patterns:[/do not tell|keep (this)?secret|don'?t call/i,/不要告诉|保密|别挂电话|不要报警/]},
{ id:'generic', label:'Generic greeting / no personal detail', weight:6, patterns:[/dear (customer|user|friend)/i,/亲爱的用户|尊敬的客户/]}
];
function analyze(text) {
var t = String(text || '');
var hits = [], score = 0;
SIGNALS.forEach(function (s) {
var matched = s.patterns.some(function (p) { return p.test(t);});
if (matched) { hits.push({ id:s.id, label:s.label, weight:s.weight}); score += s.weight;}
});
// Link present at all adds a little; very short messages with a link add more.
if (/https?:\/\//i.test(t) &&!hits.some(function(h){return h.id==='link';})) { score += 6; hits.push({id:'anylink',label:'Contains a link',weight:6});}
var ids = hits.map(function(h){return h.id;});
    if (ids.includes('credential') && (ids.includes('link') || ids.includes('anylink'))) score += 12;
    if (ids.includes('prize') && ids.includes('money')) score += 12;
    if (ids.includes('urgency') && ids.includes('money')) score += 8;
    score = Math.min(100, score);
var level = score >= 55? 'high': score >= 28? 'medium': score >= 10? 'low': 'minimal';
var advice = level === 'high'
? 'Do not click, reply, or send money/codes. Contact the organisation via its official app/number.'
: level === 'medium'
? 'Be careful: verify through an official channel before acting.'
: 'No strong scam signals found — still verify unexpected requests.';
return { score: score, level: level, hits: hits, advice: advice};
}
var SAMPLES = {
scam: '您的账户已被冻结，请立即点击链接 http://secure-bank-verify.top 输入密码和验证码解除，否则2小时后停用！',
prize: 'Congratulations! You won a free iPhone. Act now, pay the shipping fee by gift card within 24 hours: bit.ly/claim-prize',
safe: 'Hi Mum, dinner at 7 tonight? I will bring the documents you asked for. Love you.'
};
var api = { analyze: analyze, SIGNALS: SIGNALS, SAMPLES: SAMPLES};
if (typeof module!== 'undefined' && module.exports) module.exports = api;
global.ScamLens = api;

if (typeof document!== 'undefined') {
document.addEventListener('DOMContentLoaded', function () {
var input = document.getElementById('msg'), out = document.getElementById('result');
function run() {
var r = analyze(input.value);
out.innerHTML = '<div class="score ' + r.level + '">' + r.score + '<span>/100 · ' + r.level.toUpperCase() + ' RISK</span></div>' +
(r.hits.length? '<ul>' + r.hits.map(function(h){return '<li>⚠ ' + h.label + ' <b>+' + h.weight + '</b></li>';}).join('') + '</ul>': '<p>No signals matched.</p>') +
'<p class="advice">' + r.advice + '</p>';
}
document.getElementById('check').addEventListener('click', run);
document.querySelectorAll('[data-sample]').forEach(function (b) {
b.addEventListener('click', function () { input.value = SAMPLES[b.dataset.sample]; run();});
});
});
}
})(typeof window!== 'undefined'? window: globalThis);
