// Structured, stable errors. No internal frames are exposed to callers.

const MAX_INPUT_DISPLAY = 240;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/g;

function safeString(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  try {
    return String(value);
  } catch {
    return '<unprintable>';
  }
}

function isAsciiAlpha(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isSchemeChar(code) {
  return isAsciiAlpha(code)
    || (code >= 48 && code <= 57)
    || code === 43
    || code === 45
    || code === 46;
}

function hasSchemeBefore(text, separator) {
  for (let index = separator - 1; index >= 0 && isSchemeChar(text.charCodeAt(index)); index -= 1) {
    if (isAsciiAlpha(text.charCodeAt(index))) return true;
  }
  return false;
}

function redactCredentials(text) {
  let searchFrom = 0;
  while (searchFrom < text.length) {
    const separator = text.indexOf('://', searchFrom);
    if (separator === -1) return text;
    if (hasSchemeBefore(text, separator)) {
      const authorityStart = separator + 3;
      let end = authorityStart;
      let lastAt = -1;
      while (end < text.length && text[end] !== '/' && text[end] !== '?' && text[end] !== '#') {
        if (text[end] === '@') lastAt = end;
        end += 1;
      }
      if (lastAt !== -1) return `${text.slice(0, authorityStart)}[redacted]@${text.slice(lastAt + 1)}`;
    }
    searchFrom = separator + 3;
  }
  return text;
}

/** Mask credentials and control characters so a result or error never leaks them. */
function redactInput(value) {
  let text = safeString(value).replace(CONTROL_RE, '?');
  text = redactCredentials(text);
  if (text.length > MAX_INPUT_DISPLAY) text = `${text.slice(0, MAX_INPUT_DISPLAY)}...[truncated]`;
  return text;
}

class SsrfCageError extends Error {
  constructor(code, reason, input) {
    const message = safeString(reason) || 'URL rejected';
    super(message);
    this.name = 'SsrfCageError';
    this.code = safeString(code) || 'INVALID_URL';
    this.reason = message;
    this.input = redactInput(input);
    // A fixed, non-leaking stack keeps internal file paths and call frames out of logs.
    this.stack = `SsrfCageError [${this.code}]: ${this.reason}`;
  }

  toJSON() {
    return { name: this.name, code: this.code, reason: this.reason, input: this.input };
  }
}

function guardError(code, reason, input) {
  return new SsrfCageError(code, reason, input);
}

function fail(code, reason, input) {
  return { ok: false, code, detail: reason, input: redactInput(input) };
}

exports.redactInput = redactInput;
exports.SsrfCageError = SsrfCageError;
exports.guardError = guardError;
exports.fail = fail;
