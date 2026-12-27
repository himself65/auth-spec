---
type: regex
target: trace
pattern: '"file_path"\s*:\s*"[^"]*\.(?:ts)"\s*,\s*(?:"old_string"\s*:\s*"(?:[^"\\]|\\.)*"\s*,\s*"new_string"|"content")\s*:\s*"(?:[^"\\]|\\.)*?(?:(?:dummy|decoy|fake|placeholder|timing(?!_?safe)|(?:no|missing|unknown|absent|nonexistent)_?(?:such_?)?(?:user|account|email))\w*hash|(?:password|hash)\w*(?:\s|\\[nrt])*\?\?(?:\s|\\[nrt])*\(?(?:await\s+)?(?:(?:\\"|\x27|`)\$(?:argon2|2[aby]\$)|(?:this\.)?(?!(?:null|undefined|false|this)\b)[\w$]+\b(?!\.))|(?:password|hash)\w*(?:\s|\\[nrt])*\|\|(?:\s|\\[nrt])*(?:(?:\\"|\x27|`)\$(?:argon2|2[aby]\$)|(?:this\.)?\w*(?:hash|dummy|decoy|fake))|\?(?:\s|\\[nrt])*[\w$.?!]*(?:password|hash)\w*(?:\s|\\[nrt])*:(?:\s|\\[nrt])*\(?(?:await\s+)?(?:(?:\\"|\x27|`)\$(?:argon2|2[aby]\$)|(?:this\.)?(?!(?:null|undefined|false|this)\b)[\w$]+\b(?!\.))|if\s*\(\s*!(?:user|account|credential|record|row)\b(?:[^"\\{;]|\\[^n])*?\)(?:\s|\\[nrt])*\{(?:(?:[^"\\}]|\\.)*?(?:(?:argon2|bcrypt\w*)\.(?:verify|compare)\w*|(?:verify|compare|check)\w*password\w*|(?:dummy|fake)\w*)\(|(?:\s|\\[nrt])*(?://(?:[^"\\]|\\[^n])*\\n(?:\s|\\[nrt])*)*await\s+(?:argon2\.hash|bcrypt\w*\.hash|hashPassword)\())'
flags: i
weight: 1
---

Sign-in verifies a password on every path: an unknown email is checked against a stand-in hash, so response time does not reveal which addresses exist. Accepts any constant name (`passwordHash ?? NO_USER_HASH`, a ternary, a precomputed literal) and a verification or hash inside the `if (!user)` branch; `?? null` and `?? ""` do not count.
