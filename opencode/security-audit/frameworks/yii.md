# Yii — Security Audit Reference

## Secure Patterns
- Use Active Record query builder methods (`User::find()->where(['id' => $id])`) — parameterized by default
- Enable CSRF validation globally via `request->enableCsrfValidation = true` and use `Html::csrfMetaTags()`
- Implement role-based access control (RBAC) with `AccessControl` filter and `AuthManager`
- Use `Yii::$app->security->generatePasswordHash()` / `validatePassword()` for credentials
- Define `safe` attributes in model scenarios / `rules()` to control mass-assignment
- Apply `Html::encode()` on all user data rendered in views
- Use `FilterValidator` with inline functions for complex validation

## Insecure Patterns
- DAO layer (`Yii::$app->db->createCommand()`) with string-interpolated SQL — no parameter binding
- `User::find()->where("name = '$input'")` — string condition SQL injection
- `Query::where()` with raw SQL arrays (`['>', 'name', $userInput]` safe, but string syntax unsafe)
- Unsafe JSON/XML parsing via `Json::decode()` without depth limits or `XMLParser` without external entity disabling
- Using `eval()` inside view files or widget renderers
- `unserialize()` on session data or cookie values without HMAC verification

## Sinks (Dangerous APIs)
- `createCommand($sql)->queryAll()` / `->execute()` — SQLi if $sql contains user input
- `findBySql($sql, $params)` — SQLi if params ignored and $sql is concatenated
- `Query::where("status = $input")` — raw string condition bypasses parameterization
- `Yii::$app->db->createCommand()->insert($table, $data)` — safe; `$table` dynamic — table name injection
- `eval($userCode)` — arbitrary PHP execution
- `unserialize($userInput)` — deserialization RCE
- `Html::tag('div', $userContent, ['class' => $userClass])` — XSS if attributes not encoded
- `$this->redirect($userInput)` / `HeaderCollection->set('Location', $userInput)` — open redirect

## Sanitizers
- `Html::encode($text)` — HTML-entity encoding (wraps `htmlspecialchars`)
- `HtmlPurifier::process($dirtyHtml)` — rich-text HTML sanitization (requires `ezyang/htmlpurifier`)
- `filter_var($input, FILTER_SANITIZE_STRING)` / `FILTER_SANITIZE_EMAIL` — basic sanitization
- `Yii::$app->security->sanitizeFilename($filename)` — basic name sanitization
- `Json::encode()` / `Json::decode()` — JSON serialization (not a sanitizer, but safe data interchange)

## Validations
- Model `rules()` method: `[['username', 'email'], 'required']`, `['email', 'email']`
- Built-in validators: `string`, `integer`, `number`, `boolean`, `date`, `url`, `email`, `file`, `image`
- `match` validator — regex allowlist: `['password', 'match', 'pattern' => '/^[a-zA-Z0-9_]+$/']`
- `safe` validator — marks attributes as safe for mass assignment without further validation
- Inline validator — `['attribute', function($attr, $params) { … }]`
- `unique` validator — checks uniqueness in DB column (race-condition awareness via DB constraints)

## Common Errors
- **SQL injection via DAO layer** — `Yii::$app->db->createCommand("SELECT * FROM users WHERE id = $id")`
- **XSS through unencoded output** — `Html::tag('div', $userContent)` or `echo $userContent` directly in views
- **RBAC misconfiguration** — default `'?'` (guest) role allowed on admin actions; permissions not checked in `beforeAction()`
- **Mass assignment** — model attributes not listed in `safe` or `rules()`, allowing overwrite of `isAdmin`
- **Debug toolbar in production** — `YII_DEBUG = true` exposes config, DB, globals, and source code
- **Open redirect** — `$this->redirect(Yii::$app->request->get('returnUrl'))` without validation
- **Cookie validation disabled** — `enableCookieValidation = false` allows tampering with signed cookies
- **Path traversal in file handling** — `Yii::$app->request->get('file')` used in `FileHelper::getMimeType()`

## Specific Vulnerabilities
| CVE | Description |
|-----|-------------|
| CVE-2020-36324 | Yii debug toolbar — path traversal leaking source code |
| CVE-2020-15161 | Yii — insecure cookie validation configuration, cookie serialization RCE |
| CVE-2021-4175 | Yii — XSS via improperly encoded attributes in `Html::tag()` |
| — | Mass assignment via `$model->attributes = Yii::$app->request->post()` without `safe` rules |
