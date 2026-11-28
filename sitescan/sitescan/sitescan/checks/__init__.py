from . import tls, headers, content, email, dns, exposure

ALL_CHECKS = [
    ("SSL / HTTPS", tls.run),
    ("Security headers", headers.run),
    ("Page content", content.run),
    ("Email security", email.run),
    ("DNS", dns.run),
    ("Exposure", exposure.run),
]
