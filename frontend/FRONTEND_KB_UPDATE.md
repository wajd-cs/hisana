# تحديث بيانات التحليل الاحتياطي في الموقع (للعضوة الرابعة)

## ليش؟
لما الخادم ما يرد، الموقع يحلل بنفسه. لكن البيانات داخل `index.html` قديمة:

| | داخل الموقع الحين | قاعدة البيانات النهائية V1.1.1 |
|---|---|---|
| النطاقات الرسمية | 7 | **56** |
| الجهات | 6، وأرقامها مختلفة (مثلًا ENT-001 = البريد) | **52** (ENT-001 = مصرف الراجحي) |

وفيه **خلل**: `DOMAINS` مصفوفة مصفوفات، و`isOfficial` يقرأ `d.official_domain`، فما يتعرف على أي رابط رسمي في الوضع الاحتياطي.

## الملف الجديد
`hisana_kb.js`: مولّد من `backend/db/hisana.db`، فيه النطاقات والجهات وكلمات العلامة وخدمات الطرف الثالث والنطاقات المنتحلة الموثقة.

## الخطوات (3 تعديلات في `index.html`)

### 1. حمّلي الملف قبل سكربت الموقع
ضعي هذا السطر **قبل** وسم `<script>` الرئيسي:
```html
<script src="hisana_kb.js"></script>
```

### 2. استبدلي البيانات المنسوخة
احذفي الكتلة `const ENTITIES=[ ... ];` كاملة، والكتلة `const DOMAINS=[ ... ];` كاملة، وضعي مكانهما:
```js
const ENTITIES=HISANA_KB.ENTITIES;
const DOMAINS=HISANA_KB.DOMAINS.map(d=>({official_domain:d[0],entity_id:d[1],allow_subdomains:d[2]}));
```

### 3. استبدلي دالة `classify` كاملة
حتى تطابق قواعد الخادم (القاموس 9.4): رسمي ← نطاق منتحل موثق ← كلمة علامة ← جهة مدّعاة لها نطاق متحقق (مع استثناء الروابط المختصرة وخدمات الطرف الثالث):
```js
function classify(host,claimed){
 const off=DOMAINS.filter(d=>isOfficial(host,d));
 if(off.length)return{cls:'official',ents:[...new Set(off.map(d=>d.entity_id))],why:'يطابق نطاقًا رسميًا موثقًا'};
 const K=HISANA_KB,ent=id=>ENTITIES.find(x=>x.entity_id===id);
 if(K.IMPERSONATION_DOMAINS[host]){const e=ent(K.IMPERSONATION_DOMAINS[host]);return{cls:'impersonation_suspect',ents:[],why:'نطاق موثق رسميًا أنه ينتحل «'+(e?e.entity_name_ar:'جهة')+'»'};}
 for(const [t,id] of Object.entries(K.BRAND_TOKENS)){if(!K.GENERIC_TOKEN_BLOCKLIST.includes(t)&&host.includes(t)){const e=ent(id);return{cls:'impersonation_suspect',ents:[],why:'اسم المضيف يحمل اسمًا مميزًا لـ«'+(e?e.entity_name_ar:'')+'» وليس نطاقها الرسمي'};}}
 const c=claimed.find(e=>e.has_verified_domain===1);
 if(c&&!K.THIRD_PARTY_HOSTS[host])return{cls:'impersonation_suspect',ents:[],why:'الرسالة تدّعي «'+c.entity_name_ar+'» والرابط ليس من نطاقاتها الرسمية'};
 return{cls:'unknown',ents:[],why:'ليس في قاعدة نطاقاتنا ولا يشبه جهة مسجلة'};}
```

## التحقق (أوقفي الخادم ثم افحصي)
| الرابط في الرسالة | النتيجة المتوقعة |
|---|---|
| `https://www.absher.sa` | رسمي |
| `https://www.alahli.com` | رسمي |
| `أبشر: http://abshr-sa.top` | مشتبه بالانتحال |
| `مصرف الراجحي: https://bit.ly/abc` | غير معروف |
| `https://example-clinic.com` | غير معروف |

هذي النتائج نفسها اللي يطلعها الخادم، وجُرّبت الدالة على هذي الحالات.
