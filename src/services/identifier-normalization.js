import { AppError } from "../errors/app-error.js";

const PERSIAN_DIGITS = "۰۱۲۳۴۵۶۷۸۹";
const ARABIC_DIGITS = "٠١٢٣٤٥٦٧٨٩";

function toAsciiDigits(value) {
  return value
    .replace(/[۰-۹]/g, (digit) => String(PERSIAN_DIGITS.indexOf(digit)))
    .replace(/[٠-٩]/g, (digit) => String(ARABIC_DIGITS.indexOf(digit)));
}

export function normalizeNationalId(input) {
  if (typeof input !== "string") {
    throw new AppError("National ID must be a string.", {
      code: "INVALID_IDENTIFIER",
      statusCode: 422,
      publicMessage: "کد ملی واردشده معتبر نیست."
    });
  }

  const value = toAsciiDigits(input.trim());
  if (!/^\d{10}$/.test(value) || /^([0-9])\1{9}$/.test(value)) {
    throw new AppError("National ID format is invalid.", {
      code: "INVALID_IDENTIFIER",
      statusCode: 422,
      publicMessage: "کد ملی باید ۱۰ رقم معتبر باشد."
    });
  }

  const checkDigit = Number(value[9]);
  const sum = value.slice(0, 9).split("").reduce(
    (total, digit, index) => total + Number(digit) * (10 - index),
    0
  );
  const remainder = sum % 11;
  const expected = remainder < 2 ? remainder : 11 - remainder;

  if (checkDigit !== expected) {
    throw new AppError("National ID checksum is invalid.", {
      code: "INVALID_IDENTIFIER",
      statusCode: 422,
      publicMessage: "کد ملی واردشده معتبر نیست."
    });
  }

  return value;
}

export function normalizeMobile(input) {
  if (typeof input !== "string") {
    throw new AppError("Mobile number must be a string.", {
      code: "INVALID_IDENTIFIER",
      statusCode: 422,
      publicMessage: "شماره همراه واردشده معتبر نیست."
    });
  }

  const compact = toAsciiDigits(input.trim()).replace(/[\\s()-]/g, "");
  const digits = compact.replace(/^(?:\\+98|0098|98)/, "0");
  if (!/^09\\d{9}$/.test(digits)) {
    throw new AppError("Iranian mobile number format is invalid.", {
      code: "INVALID_IDENTIFIER",
      statusCode: 422,
      publicMessage: "شماره همراه باید به‌صورت معتبر وارد شود."
    });
  }

  return `+98${digits.slice(1)}`;
}

export function normalizeIdentifier(identifierType, input) {
  if (identifierType === "national_id") return normalizeNationalId(input);
  if (identifierType === "mobile") return normalizeMobile(input);

  throw new AppError(`Unsupported identifier type: ${identifierType}.`, {
    code: "UNSUPPORTED_IDENTIFIER_TYPE",
    statusCode: 422,
    publicMessage: "نوع شناسه پشتیبانی نمی‌شود."
  });
}
