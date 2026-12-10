# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Version 0.1.2 - 2026-12-09

### Fixed

- Apply configured `timeoutMillis` (`connectTimeout`, `socketTimeout`, `connectionRequestTimeout`) to Apache HttpClient in `CertificateHttpClientConfig` to prevent leaked connections and pool exhaustion after transient stalls
- Configure HTTP connection pool limits (`maxConnPerRoute`, `maxConnTotal`) and expired/idle connection eviction instead of Apache HttpClient defaults
- Use a shorter HTTP timeout than the Resilience4j `TimeLimiter` in `AuditLogNGCommunicator`, close `CloseableHttpResponse` via try-with-resources, create a fresh `HttpPost` per retry attempt, and disable duplicate Apache HttpClient retries

## Version 0.0.4 - 2026-02-02

### Added

- Support for dynamic namespace selection via event payload (`AuditLogNG.NAMESPACE_ATTRIBUTE`)

## Version 0.0.3 - 2026-01-19

### Added

- Auto-populate userInitiatorId from the context

## Version 0.0.2 - 2025-10-30

### Added

- Support for sending generic audit log events 

## Version 0.0.1 - 2025-07-04

### Added

- Initial release
