export class AppError extends Error {
  constructor(message, { code = "REQUEST_FAILED", statusCode = 400, publicMessage = message, cause } = {}) {
    super(message, { cause });
    this.name = "AppError";
    this.code = code;
    this.statusCode = statusCode;
    this.publicMessage = publicMessage;
  }
}

export class IdentifierAlreadyExistsError extends AppError {
  constructor() {
    super("The identifier is already registered.", {
      code: "IDENTIFIER_ALREADY_EXISTS",
      statusCode: 409,
      publicMessage: "امکان ثبت این شناسه وجود ندارد."
    });
  }
}

export class IdentifierKeyConfigurationError extends AppError {
  constructor(message, cause) {
    super(message, {
      code: "IDENTIFIER_KEY_CONFIGURATION_ERROR",
      statusCode: 500,
      publicMessage: "پیکربندی امن کلیدهای شناسه کامل نیست.",
      cause
    });
  }
}

export class IdentifierIntegrityError extends AppError {
  constructor(message = "Identifier integrity invariant failed.") {
    super(message, {
      code: "IDENTIFIER_INTEGRITY_ERROR",
      statusCode: 500,
      publicMessage: "در یکپارچگی اطلاعات شناسه مشکلی رخ داده است."
    });
  }
}
