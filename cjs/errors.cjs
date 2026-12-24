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

const AUTHORITY_START_RE = /^[\u0000-\u0020\s\ufeff]*(?:[A-Za-z][A-Za-z0-9+.\t\r\n-]*:)?[\s/\\]*/;
const USERINFO_RE = /\/\/[^/?#]*@/g;

function redactCredentials(text) {
  const startMatch = AUTHORITY_START_RE.exec(text);
  const start = startMatch ? startMatch[0].length : 0;
  let end = start;
  while (end < text.length && text[end] !== '/' && text[end] !== '?' && text[end] !== '#') end += 1;
  const at = end === start ? -1 : text.lastIndexOf('@', end - 1);
  let redacted = text;
  if (at >= start && (start > 0 || text.slice(0, at).includes(':'))) {
    redacted = `${redacted.slice(0, start)}[redacted]${redacted.slice(at)}`;
  }
  return redacted.replace(USERINFO_RE, '//[redacted]@');
}

/** Mask credentials and control characters so a result or error never leaks them. */
function redactInput(value) {
  let text = redactCredentials(safeString(value));
  text = text.replace(CONTROL_RE, '?');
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
