# راهنمای سرویس رمزنگاری شناسه ملی

## هدف و دامنه

این ماژول مقدار شناسه را پیش از ذخیره‌سازی با AES-256-GCM رمزنگاری می‌کند. خروجی باینری در ستون `user_identifiers.encrypted_value` (نوع PostgreSQL `BYTEA`) ذخیره می‌شود و شماره نسخه کلید در ستون `encryption_key_version` (نوع `SMALLINT`) قرار می‌گیرد. این پیاده‌سازی هیچ Migration یا تغییری در پایگاه داده ایجاد نمی‌کند.

## تنظیم کلیدها

دو متغیر محیطی مستقل لازم است:

- `IDENTIFIER_ENCRYPTION_KEYS_JSON`: کلیدهای ۳۲ بایتی AES-256 با قالب JSON و Base64 استاندارد.
- `IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION`: نسخه‌ای که برای رمزنگاری داده‌های جدید استفاده می‌شود.

نمونه قالب (مقادیر زیر صرفاً جای‌نگهدارند و نباید استفاده شوند):

```env
IDENTIFIER_ENCRYPTION_KEYS_JSON={"national_id":{"1":"BASE64_32_BYTE_KEY_VERSION_1","2":"BASE64_32_BYTE_KEY_VERSION_2"}}
IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION=2
```

کلید واقعی باید با مولد رمزنگاری امن و به‌صورت مستقل برای محیط موردنظر تولید شود. کلیدها را در Git، گزارش‌ها، پیام‌های خطا یا کد منبع قرار ندهید. کلیدهای AES باید با کلیدهای HMAC متفاوت باشند و ترجیحاً در Secret Manager نگهداری شوند.

هر کلید باید دقیقاً ۳۲ بایت باشد. نسخه‌ها عدد صحیح مثبت از ۱ تا ۳۲۷۶۷ هستند. نسخه فعال باید در keyring موجود باشد. برای رمزگشایی رکوردهای قدیمی، کلید نسخه قدیمی باید تا پایان مهاجرت داده‌ها در keyring باقی بماند.

## قالب باینری ذخیره‌شده

`encrypted_value` دارای این ساختار است:

| بخش | اندازه |
|---|---:|
| Magic / format marker (`HID1`) | ۴ بایت |
| Nonce تصادفی | ۱۲ بایت |
| GCM authentication tag | ۱۶ بایت |
| Ciphertext | به اندازه متن رمز‌شده |

Nonce با `crypto.randomBytes(12)` برای هر عملیات تولید می‌شود. هیچ nonceای نباید برای یک کلید تکرار شود. شناسه کاربر، نوع شناسه، نسخه کلید و شناسه دامنه در AAD قرار می‌گیرند؛ بنابراین جابه‌جایی ciphertext بین کاربران، انواع شناسه یا نسخه‌های کلید، اعتبارسنجی GCM را ناموفق می‌کند.

## رابط استفاده

```js
import {
  encryptIdentifier,
  decryptIdentifier
} from "../services/identifier-encryption.service.js";
import { claimIdentifier } from "../services/identifier-hmac.service.js";

const encrypted = encryptIdentifier({
  userId,
  identifierType: "national_id",
  value: submittedNationalId
});

const identifier = await claimIdentifier({
  userId,
  identifierType: "national_id",
  value: submittedNationalId,
  encryptedValue: encrypted.encryptedValue,
  encryptionKeyVersion: encrypted.encryptionKeyVersion
});
```

برای رمزگشایی، همان `userId`، `identifierType` و نسخه ذخیره‌شده را ارائه کنید. خروجی `decryptIdentifier` مقدار canonical شناسه است. از خروجی رمزگشایی فقط در مسیرهای کنترل‌شده استفاده کنید و آن را در log، telemetry، خطا یا پاسخ عمومی API قرار ندهید.

## چرخش کلید

۱. کلید نسخه جدید و مستقل ۳۲ بایتی تولید کنید.
۲. نسخه جدید را به `IDENTIFIER_ENCRYPTION_KEYS_JSON` اضافه کنید و نسخه فعال را به آن تغییر دهید.
۳. رمزنگاری رکوردهای جدید با نسخه فعال انجام می‌شود.
۴. رکوردهای قدیمی با نسخه ثبت‌شده خودشان رمزگشایی و با نسخه جدید دوباره رمزنگاری شوند؛ عملیات باید اتمیک و قابل ازسرگیری باشد.
۵. پس از شمارش و اعتبارسنجی اینکه هیچ رکوردی از نسخه قدیمی باقی نمانده، نسخه قدیمی را از keyring خارج کنید.

**این بسته هنوز job چرخش/بازرمزنگاری انبوه را پیاده‌سازی نمی‌کند.** حذف کلید قدیمی پیش از اثبات صفر بودن رکوردهای وابسته، داده‌ها را غیرقابل‌بازیابی می‌کند.

## محدودیت‌ها و ملاحظات

- این سرویس در حال حاضر برای `national_id` کار می‌کند، چون نرمال‌سازی شناسه‌های دیگر هنوز تعریف نشده است.
- کلیدها از environment خوانده می‌شوند؛ در استقرار واقعی از Secret Manager یا KMS استفاده کنید و دسترسی فایل/فرایند را محدود کنید.
- پاک‌سازی Buffer در Node.js best-effort است؛ به‌دلیل مدیریت حافظه runtime، تضمین پاک‌شدن همه کپی‌های داخلی وجود ندارد.
- این سرویس به route، ثبت‌نام، ورود، audit logging یا job چرخش متصل نشده است.
- آزمون‌های این بسته unit test هستند؛ آزمون یکپارچگی با PostgreSQL و آزمون فرایندهای واقعی هنوز باید جداگانه انجام شوند.
- هیچ کلید واقعی در `.env.example` قرار نگیرد و از کلیدهای نمونه در محیط عملیاتی استفاده نشود.
