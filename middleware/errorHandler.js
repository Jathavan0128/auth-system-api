
module.exports = (err, req, res, next) => {
  console.error(err); 
  const status = err.statusCode || 500;
  const code = err.code || 'internal_error';
  const message = err.message || 'Internal Server Error';
  const details = err.details;
  const payload = { error: { code, message } };
  if (details && process.env.NODE_ENV === 'development') payload.error.details = details;
  res.status(status).json(payload);
};
