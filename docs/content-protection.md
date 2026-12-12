# Content protection

HTTP, CONNECT and SOCKS5 use destination checks and restricted resolution. UDP requires an identifiable destination for domain rules. Policy changes can close active tunnels. Numeric destinations cannot reliably identify domains. No TLS interception or inspection of encrypted payloads occurs.

Enroll with WRAPLINK_CONTENT_SYNC=true and an HTTPS WRAPLINK_CONTENT_URL after migration 131. Enrollment defaults off. Use a private writable WRAPLINK_CONTENT_DIR. See platform/docs/content-protection.md for deployment, freshness and rollback.
