# Java Secure Coding Module (Spring Boot, Jakarta EE)

- **ID:** `lang-java-secure-coding`
- **Scope:** Language module `java` — installed when `pom.xml`, `build.gradle(.kts)` or `*.java` files are detected.
- Cross-reference: `law-01` … `law-07`, `cve-java-spring-deserialization-rce`.

---

## 1. Law → Java map

| Law | Use | Never |
| :--- | :--- | :--- |
| 1 Directories | Expose only `static/` resources; serve uploads from a non-public path | Mapping `file:/` roots as resource handlers |
| 2 Uploads | Apache Tika / magic bytes, `UUID.randomUUID()` names, `spring.servlet.multipart.max-file-size` | `MultipartFile.getOriginalFilename()` as path |
| 3 SQL | `PreparedStatement`, JPA named parameters, Spring Data derived queries | `"... WHERE id = " + id`, `createNativeQuery(concat)` |
| 4 AuthZ | `@PreAuthorize("@perm.owns(#id, principal)")`, ownership in the repository query | `permitAll()` + manual checks |
| 5 XSS/CSP | Thymeleaf `th:text`, JSP `<c:out>`, Spring Security headers | `th:utext`, `escapeXml="false"` on user data |
| 6 Secrets | `${ENV_VAR}` placeholders, Vault/secret manager, `.gitignore` for `application-*.properties` with secrets | Passwords in `application.properties` |
| 7 CSRF/Brute force | Keep Spring Security CSRF **enabled**, `BCryptPasswordEncoder`/Argon2, rate limiting (Bucket4j) | `csrf().disable()` on browser apps, `ObjectInputStream` on untrusted data |

## 2. Spring Security baseline

```java
@Bean
SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http
      .authorizeHttpRequests(a -> a.requestMatchers("/actuator/health").permitAll().anyRequest().authenticated())
      .headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives("default-src 'self'; frame-ancestors 'none'"))
                     .frameOptions(f -> f.deny()))
      .sessionManagement(s -> s.sessionFixation().migrateSession());
    return http.build();   // CSRF protection stays enabled by default
}
```
`application.properties`: `server.servlet.session.cookie.http-only=true`, `server.servlet.session.cookie.secure=true`, `server.servlet.session.cookie.same-site=strict`, `management.endpoints.web.exposure.include=health`.

## 3. Dangerous constructs

```text
new ObjectInputStream(   (without ObjectInputFilter)    Runtime.getRuntime().exec(   new ProcessBuilder("sh","-c", userInput)
DocumentBuilderFactory.newInstance() (without disabling DOCTYPE)    objectMapper.activateDefaultTyping(
Statement.executeQuery("..." + x)    Paths.get(base, userInput) (without normalize + startsWith)
```
Safe patterns: see `cve-java-spring-deserialization-rce` (`ObjectInputFilter`, XXE-hardened factory, `SecurePathResolver`).

## 4. Supply chain

```sh
mvn -B verify org.owasp:dependency-check-maven:check     # or: gradle dependencyCheckAnalyze
mvn enforcer:enforce                                     # ban duplicate/unsafe versions
```
- Pin versions (BOM), keep a lock mechanism (Gradle dependency locking), use trusted repositories only, verify checksums, rebuild images from patched base layers.

## Verification checklist
- [ ] Dependency-Check has no HIGH/CRITICAL (or documented suppressions)
- [ ] `npx ai-security-guidance audit` shows no CRITICAL/HIGH
- [ ] CSRF enabled for browser sessions; actuator limited to `health`
