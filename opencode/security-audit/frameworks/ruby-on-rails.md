# Ruby on Rails — Security Audit Reference

## Secure Patterns
- **ActiveRecord parameterized queries** — `User.where(email: params[:email])` — safe by default
- **Strong Parameters** — `params.require(:user).permit(:name, :email)` — mass-assignment protection
- **ERB auto-escaping** — `<%= ... %>` escapes HTML by default (never `raw` unless sanitized)
- **Devise** — battle-tested authentication (password hashing, lockout, remember-me tokens)
- **CanCanCan / Pundit** — authorization DSL with policy files / ability classes
- **SecureRandom** — `SecureRandom.hex(32)` for tokens, sessions, API keys

## Insecure Patterns
- String interpolation in `where()` or `order()` — `User.where("email = '#{params[:email]}'")` → SQLi
- `skip_before_action :authenticate_user!` without re-applying auth on specific actions
- `params.permit!` — bypasses strong parameter protection → mass assignment
- `render inline: user_input` — executes arbitrary ERB template code (RCE)
- `raw()` / `html_safe` on user content without prior sanitization → XSS

## Sinks (dangerous functions receiving user data)
| Sink | Risk |
|------|------|
| `User.where("email = '#{params[:email]}'")` | SQLi |
| `User.find_by_sql("SELECT ... WHERE #{condition}")` | SQLi |
| `User.where(params[:query])` | Mass assignment |
| `render inline: user_input` | ERB injection / RCE |
| `render text: user_input` | XSS (in older Rails without proper content-type) |
| `redirect_to params[:url]` | Open redirect |
| `send_file user_path` | Path traversal |
| `link_to "click", params[:url]` | Open redirect |
| `eval(params[:code])` | RCE |
| `load(params[:file])` | RCE |
| `send_data user_data` | Information disclosure / XSS |
| `YAML.load(user_input)` / `Psych.load(user_input)` | YAML deserialization RCE |

## Sanitizers
- **ERB `<%= %>`** — auto-HTML-escapes all output (core protection)
- **`sanitize()` helper** — `sanitize(@post.body, tags: %w[p b i em strong a], attributes: %w[href])`
- **`strip_tags()`** — removes all HTML tags from a string
- **`html_escape()`** (aliased as `h()`) — escapes HTML entities
- **rails-html-sanitizer** — `Rails::Html::WhiteListSanitizer` / `Rails::Html::FullSanitizer`
- **Loofah** — underlying HTML5 parser-based sanitizer used by rails-html-sanitizer
- **`ActionController::Base.helpers.sanitize()`** — available in controllers/models

## Validations
- **Strong Parameters** — `require` / `permit` on controller params (first line of defense)
- **ActiveRecord validations** — `validates :email, presence: true, format: { with: URI::MailTo::EMAIL_REGEXP }`
- **`validates :age, numericality: { only_integer: true, greater_than: 0 }`**
- **`validates_format_of :username, with: /\A[a-zA-Z0-9_-]+\z/`**
- **`validates_length_of :bio, minimum: 1, maximum: 500`**
- **`validates_each :field`** — custom block-based validation
- **`validate :custom_method`** — private method for complex cross-field validation

## Common Errors
- String interpolation in ActiveRecord `where()` / `order()` / `having()` → **SQL injection**
- `params.permit!` in strong parameters → mass assignment (any column can be set)
- `skip_before_action :authenticate_user!` / `:authorize_user` → **auth bypass**
- `secret_key_base` committed to version control → session forgery / cookie tampering
- `serialize :preferences` column (YAML serialization) → **YAML deserialization RCE**
- `raw()` / `html_safe` in views without `sanitize()` → stored/reflected **XSS**
- `redirect_to params[:url]` without `:back` validation → **open redirect**
- `YAML.load(user_input)` / `Psych.load(user_input)` → **RCE via object deserialization**
- Dynamically generated attribute methods with user-suffixed column names → mass assignment

## Specific CVEs
| CVE | Component | Impact |
|-----|-----------|--------|
| CVE-2023-22792 | Rails (`redirect_back`) | DoS via crafted `HTTP_REFERER` header |
| CVE-2023-22794 | ActiveRecord | SQLi via crafted comment in query logging |
| CVE-2022-32224 | YAML / Psych | RCE via YAML deserialization in `ActiveRecord::Base.yaml_encoder` |
| CVE-2023-38037 | Active Support | DoS via specially crafted String parameter |
| CVE-2022-23520 | rails-html-sanitizer / Loofah | XSS via `<svg>` with `<use xlink:href>` attribute |
