function extend(target, source) {
  Object.keys(source).forEach(function (key) {
    var src = source[key];
    if (src && typeof src === 'object') {
      target[key] = extend(target[key] || (Array.isArray(src) ? [] : {}), src);
    } else {
      target[key] = src;
    }
  });
  return target;
}

function applyWidgetOptions(defaults, rawJson) {
  var userOptions = JSON.parse(rawJson);
  return extend(defaults, userOptions);
}

module.exports = { extend: extend, applyWidgetOptions: applyWidgetOptions };
