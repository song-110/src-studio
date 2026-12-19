"""子域接管（Subdomain Takeover）疑似检测。"""
from __future__ import annotations

from ..findings import Finding
from .base import CheckContext

ID = "takeover"
NAME = "子域接管"

REMEDIATION = "删除指向已释放云服务的 CNAME 记录，或在云平台重新占用该资源；发布前统一审计悬空 DNS 记录。"

# (CNAME 后缀, 云服务名, 页面特征)
SERVICES: list[tuple[str, str, tuple[str, ...]]] = [
    ("github.io", "GitHub Pages", ("there isn't a github pages site here", "404 there isn't a github pages")),
    ("herokuapp.com", "Heroku", ("no such app", "there is no app configured at that hostname")),
    ("s3.amazonaws.com", "AWS S3", ("nosuchbucket", "the specified bucket does not exist")),
    ("cloudfront.net", "AWS CloudFront", ("bad request", "the request could not be satisfied")),
    ("azurewebsites.net", "Azure Web App", ("404 web site not found", "app service")),
    ("cloudapp.azure.com", "Azure VM", ("not found",)),
    ("trafficmanager.net", "Azure Traffic Manager", ("not found",)),
    ("blob.core.windows.net", "Azure Blob", ("blobnotfound",)),
    ("netlify.app", "Netlify", ("not found", "page not found")),
    ("netlify.com", "Netlify", ("not found",)),
    ("bitbucket.io", "Bitbucket Pages", ("repository not found",)),
    ("readthedocs.io", "ReadTheDocs", ("404", "not found")),
    ("ghost.io", "Ghost", ("site not found",)),
    ("surge.sh", "Surge", ("project not found",)),
    ("statuspage.io", "Statuspage", ("page not found",)),
    ("zendesk.com", "Zendesk", ("help center not found",)),
    ("pantheonsite.io", "Pantheon", ("404",)),
    ("wpengine.com", "WP Engine", ("404",)),
    ("unbouncepages.com", "Unbounce", ("not found",)),
    ("smugmug.com", "SmugMug", ("not found",)),
]


def run(ctx: CheckContext) -> list[Finding]:
    if ctx.resolver is None:
        return []
    host = ctx.live.host
    cnames = ctx.resolver.cname(host)
    if not cnames:
        return []
    body = ""
    findings: list[Finding] = []
    for cname in cnames:
        for suffix, service, fingerprints in SERVICES:
            if not cname.endswith(suffix):
                continue
            if not body:
                resp = ctx.client.get(ctx.origin + "/", allow_redirects=True)
                body = (resp.text or "")[:60000].lower()
            if not any(marker in body for marker in fingerprints):
                continue
            findings.append(
                Finding(
                    check_id=ID,
                    title=f"疑似子域接管：{host} -> {service}",
                    severity="high",
                    url=ctx.origin + "/",
                    evidence=f"CNAME: {cname}\n服务: {service}\n页面特征匹配，资源可能已被释放",
                    description="子域 CNAME 指向已释放的第三方服务，攻击者可重新注册同名资源完全控制该子域，进而钓鱼、窃取 Cookie 或绕过域白名单。",
                    remediation=REMEDIATION,
                    confidence="medium",
                )
            )
            break
    return findings