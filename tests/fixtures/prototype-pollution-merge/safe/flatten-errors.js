function flattenErrors(errors, prefix, acc) {
  const result = acc || {};
  for (const [field, detail] of Object.entries(errors)) {
    const path = prefix ? prefix + '.' + field : field;
    if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
      flattenErrors(detail, path, result);
    } else {
      result[path] = Array.isArray(detail) ? detail.join(', ') : String(detail);
    }
  }
  return result;
}

function sendValidationError(res, error) {
  res.status(422).json({ errors: flattenErrors(error.format(), '', null) });
}

module.exports = { sendValidationError };
