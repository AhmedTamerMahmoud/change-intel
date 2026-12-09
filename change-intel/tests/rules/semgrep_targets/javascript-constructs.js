const vm = require("vm");

// ruleid: sg-twin-js-eval
eval(userCode);
// ruleid: sg-twin-js-eval
const f = new Function("a", body);
// ruleid: sg-twin-js-eval
setTimeout("doIt()", 10);
// ruleid: sg-twin-js-eval
vm.runInNewContext(code, sandbox);
// ok: sg-twin-js-eval
setTimeout(() => doIt(), 10);
// ok: sg-twin-js-eval
const s = "eval(x) in a string";
