export function errorHandler(error, req, res, next) {
  if (res.headersSent) {
    return next(error);
  }

  const statusCode =
    Number.isInteger(error.statusCode) &&
    error.statusCode >= 400 &&
    error.statusCode <= 599
      ? error.statusCode
      : 500;

  // Do not print request bodies, credentials, tokens, or database details.
  if (process.env.NODE_ENV === "production") {
    console.error({
      level: "error",
      code: error.code || "INTERNAL_ERROR",
      statusCode,
      method: req.method,
      path: req.path,
      timestamp: new Date().toISOString()
    });
  } else {
    console.error(error);
  }

  res.status(statusCode).json({
    success: false,
    code: statusCode === 500 ? "INTERNAL_SERVER_ERROR" : (error.code || "REQUEST_FAILED"),
    message:
      error.publicMessage ||
      (process.env.NODE_ENV === "production"
        ? (statusCode === 500 ? "Internal server error" : "Request failed")
        : (error.message || "Request failed"))
  });
}
