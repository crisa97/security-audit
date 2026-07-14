# Sinks Rule

## Purpose
Catalog every dangerous function, method, API, and operation that can execute, interpret, or expose tainted data. Claude must identify every sink reachable from any source in the application.

## Sink Classification

### SQL / Database Sinks

| Sink Type | Functions/Methods | Language |
|-----------|------------------|----------|
| Direct SQL | `Statement.executeQuery()`, `Statement.executeUpdate()` | Java |
| Dynamic SQL | `createQuery(sql)`, `createNativeQuery(sql)` | Java/JPA |
| Raw queries | `Model.findBySql()`, `Model.query(sql)` | PHP/Laravel |
| Direct query | `db.execute(sql)`, `db.raw(sql)` | Node/JS |
| Raw SQL | `cursor.execute(sql)`, `conn.execute(sql)` | Python |
| CRUD raw | `Model.rawQuery()`, `Model.execSQL()` | Android |
| ADO.NET | `SqlCommand(cmd)`, `cmd.CommandText = sql` | .NET |
| Raw SQL | `db.Raw(sql)`, `db.Exec(sql)` | Go/GORM |
| Active Record | `where("name = '#{input}'")` | Ruby on Rails |

**Safe alternative**: Parameterized queries: `?`, `:name`, `@p0`, `$1`, prepared statements

### NoSQL Sinks

| Sink Type | Functions/Methods | Database |
|-----------|------------------|----------|
| JavaScript eval | `$where`, `$function` | MongoDB |
| Regex injection | `$regex` with user input | MongoDB |
| MapReduce | `db.collection.mapReduce()` with JS | MongoDB |
| Query injection | `{"field": {"$gt": ""}}` | MongoDB |
| CouchDB | `{key: user_input}` without validation | CouchDB |
| DynamoDB | `ExpressionAttributeValues` injection | DynamoDB |

**Safe alternative**: Strict schema validation, parameterized query builders

### OS Command Sinks

| Sink Type | Functions/Methods | Language |
|-----------|------------------|----------|
| Shell exec | `Runtime.exec()`, `ProcessBuilder` with shell | Java |
| Shell exec | `exec()`, `system()`, `shell_exec()`, `passthru()`, `` ` `` | PHP |
| Shell exec | `exec()`, `spawn()`, `fork()`, `child_process.exec()` | Node |
| Shell exec | `os.system()`, `subprocess.call()`, `subprocess.Popen(shell=True)` | Python |
| Shell exec | `Process.Start()`, `Process.StartInfo` | .NET |
| Shell exec | `os/exec.Command` with `bash -c` | Go |

**Safe alternative**: `subprocess.run([cmd, arg])` without `shell=True`, `exec.Command(cmd, arg)`

### File System Sinks

| Sink Type | Functions/Methods | Risk |
|-----------|------------------|------|
| Path traversal | `open(path)`, `fs.readFileSync(path)` | LFI/RFI |
| Path traversal | `file_get_contents(path)`, `include(path)` | LFI/RFI |
| Path traversal | `new File(path)`, `FileReader(path)` | LFI |
| File write | `fwrite()`, `file_put_contents()`, `fs.writeFile()` | RCE (if overwrites code) |
| Archive extract | `tar.extract()`, `zip.extract()`, `unzip()` | Zip slip |
| File delete | `unlink()`, `fs.unlink()`, `File.delete()` | DoS |

**Safe alternative**: Canonical path check, chroot jail, allowlist of allowed paths

### Template Engine Sinks (SSTI)

| Sink Type | Functions/Methods | Language |
|-----------|------------------|----------|
| SSTI | `Template(velocity).merge()`, `eval(template)` | Java |
| SSTI | `render()`, `renderString()` | Python/Jinja2 |
| SSTI | `eval()`, `render()` | Ruby/ERB |
| SSTI | `Template.Render()`, `Mustache` unescaped | Go |
| SSTI | `eval`, `new Function()` for templates | JS/Node |
| SSTI | `Template.Parse()`, `template.Must()` with user input | Go |

**Safe alternative**: Logic-less templates, context-aware auto-escaping, sandboxed rendering

### Code Execution Sinks

| Sink Type | Functions/Methods | Language |
|-----------|------------------|----------|
| Eval | `eval()`, `new Function()`, `setTimeout(string)` | JS |
| Code exec | `eval`, `exec()`, `compile()` with user input | Python |
| Reflection | `Method.invoke()`, `Class.forName().newInstance()` | Java |
| Code exec | `create_function()`, `assert()`, `preg_replace('/e')` | PHP |
| Compilation | `CSharpCodeProvider.CompileAssemblyFromSource()` | .NET |
| Eval | `eval()`, `binding.eval()` | Ruby |

**Safe alternative**: Sandboxed eval (still risky), no eval with user data, proper parsing

### Deserialization Sinks

| Sink Type | Functions/Methods | Language |
|-----------|------------------|----------|
| Java serial | `ObjectInputStream.readObject()`, `readUnshared()` | Java |
| YAML | `yaml.load()`, `Yaml().load()` | Python/PyYAML |
| Pickle | `pickle.loads()`, `cPickle.loads()` | Python |
| PHP serial | `unserialize()` | PHP |
| .NET | `BinaryFormatter.Deserialize()`, `SoapFormatter` | .NET |
| JSON with reviver | `JSON.parse(, reviver)` | JS |
| Marshal | `Marshal.load()`, `Marshal.restore()` | Ruby |

**Safe alternative**: `yaml.safe_load()`, `JSON.parse()` (safe), allowlist-based deserialization

### Network Sinks (SSRF)

| Sink Type | Functions/Methods | Language |
|-----------|------------------|----------|
| URL fetch | `URL.openConnection()`, `HttpURLConnection`, `OkHttp` | Java |
| HTTP client | `axios.get(userUrl)`, `fetch(userUrl)`, `request(userUrl)` | Node |
| URL fetch | `urllib.request()`, `requests.get(userUrl)` | Python |
| HTTP client | `HttpClient.GetAsync(userUrl)` | .NET |
| URL fetch | `http.Get(userUrl)`, `url.Parse()` | Go |
| File read | `file_get_contents(url)`, `include(url)` | PHP |

**Safe alternative**: URL allowlist, strict URL validation (no private IPs), dedicated HTTP client with restrictions

### LDAP Sinks

| Sink Type | Functions/Methods | Language |
|-----------|------------------|----------|
| LDAP search | `ldap_search()`, `ldap_list()`, `DirContext.search()` | Multi |
| LDAP modify | `ldap_modify()`, `ModificationItem` | Multi |

**Safe alternative**: LDAP encoding for DN/filter, parameterized LDAP queries

### XPath / XML Sinks

| Sink Type | Functions/Methods | Language |
|-----------|------------------|----------|
| XPath | `xpath.evaluate()`, `XPath.evaluate()` | Java |
| XPath | `xpath()`, `DOMXPath->query()` | PHP |
| XPath | `lxml.xpath()` | Python |
| XXE | `DocumentBuilder.parse()` without XXE protection | Java |
| XXE | `simplexml_load_file()`, `DOMDocument.load()` | PHP |
| XXE | `lxml.etree.parse()`, `xml.dom.minidom.parse()` (no defenses) | Python |

**Safe alternative**: Disable external entity resolution, use data transfer objects instead of raw queries

## How Claude Should Reason

```
For each sink identified:
  1. IDENTIFY [file:line]: function, library, context
  2. CLASSIFY sink type: SQL, NoSQL, shell, file, template, code, deserialization, network, LDAP, XML, XXE
  3. CHECK reachability: Is there a tainted data path from any source to this sink?
     - If YES: Flag as vulnerable (see taint-analysis.md)
     - If NO: Note as potential sink (but no current vulnerability)
  4. CHECK parameterization: Is the sink called with user-controlled strings or parameters?
     - STRING CONCATENATION: Flag as vulnerable
     - PARAMETERIZED/PREPARED: Note as safe (verify params are bound, not substituted)
  5. DEPTH ANALYSIS:
     - Direct sink: source → sink (high confidence)
     - Indirect sink: source → transform → sink (medium confidence if transformations validated)
     - Chained sink: source → sink1 → sink2 (check compound effects)
```

## Default Stance

**Every sink is a potential vulnerability.** Claude must trace the path from every source to every sink, even if the path goes through multiple files, services, or data stores.
