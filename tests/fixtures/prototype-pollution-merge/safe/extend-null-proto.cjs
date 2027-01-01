function isUnsafeKey(key) {
  return key === '__proto__' || key === 'constructor' || key === 'prototype';
}

function extend(target, source) {
  Object.keys(source).forEach(function (key) {
    if (isUnsafeKey(key)) return;
    var src = source[key];
    if (src && typeof src === 'object' && !Array.isArray(src)) {
      target[key] = extend(target[key] || Object.create(null), src);
    } else {
      target[key] = src;
    }
  });
  return target;
}

function applyWidgetOptions(defaults, rawJson) {
  var userOptions = JSON.parse(rawJson);
  return extend(Object.assign(Object.create(null), defaults), userOptions);
}

module.exports = { extend: extend, applyWidgetOptions: applyWidgetOptions };
