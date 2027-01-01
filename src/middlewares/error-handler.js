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

  // Expected client errors (4xx) are part of normal API behavior and
  // should not flood the console. Log only server-side failures.
  if (statusCode >= 500) {
    if (process.env.NODE_ENV === "production") {
      // Never log request bodies, credentials, tokens, or raw database errors.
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
