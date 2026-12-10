"""TakeoverCheck — subdomain takeover: CNAMEs to deprovisioned cloud / SaaS resources (service fingerprints in DNS
and in the HTTP answer), CNAME targets on unregistered domains, delegations to name servers that no longer serve the
zone (Route 53, Azure DNS, DigitalOcean, Google Cloud DNS…), dangling MX records and SPF includes of unregistered
domains. Detection with evidence; nothing is claimed or registered."""
from __future__ import annotations

import re

from . import __version__
from . import _core as core
from . import _dns as dns
from . import _recon as recon
from . import _web as web

# (service, CNAME suffixes, HTTP body regex or None, dangling NXDOMAIN takeover?, status, note)
#   status "vulnerable": documented takeovers; "edge": possible in some configurations (verify by hand)
FINGERPRINTS = [
    ("AWS S3", [".s3.amazonaws.com", ".s3-website", ".s3.dualstack", "s3-website-", ".s3-"], r"NoSuchBucket|The specified bucket does not exist", False, "vulnerable",
     "create a bucket with the same name in any region"),
    ("AWS Elastic Beanstalk", [".elasticbeanstalk.com"], None, True, "vulnerable", "create an environment with the same CNAME prefix"),
    ("AWS CloudFront", [".cloudfront.net"], r"The request could not be satisfied.{0,200}Bad request", False, "edge",
     "an alternate domain name can only be added with a valid certificate for it; verify by hand"),
    ("Azure App Service", [".azurewebsites.net"], r"404 Web Site not found", True, "vulnerable", "create a web app with the same name"),
    ("Azure Cloud Service", [".cloudapp.net", ".cloudapp.azure.com"], None, True, "vulnerable", "create the cloud service / public IP DNS label"),
    ("Azure Traffic Manager", [".trafficmanager.net"], None, True, "vulnerable", "create a Traffic Manager profile with the name"),
    ("Azure Blob Storage", [".blob.core.windows.net"], r"The specified account does not exist", True, "vulnerable", "create the storage account"),
    ("Azure CDN / Front Door", [".azureedge.net", ".azurefd.net"], None, True, "vulnerable", "create the CDN endpoint / Front Door profile"),
    ("Azure API Management", [".azure-api.net"], None, True, "vulnerable", "create the API Management service"),
    ("Azure Container Instances", [".azurecontainer.io"], None, True, "vulnerable", "create a container group with the DNS label"),
    ("Azure Static Web Apps", [".azurestaticapps.net"], None, True, "edge", "custom domains need validation; verify by hand"),
    ("GitHub Pages", [".github.io"], r"There isn't a GitHub Pages site here|For root URLs \(like http://example.com/\) you must provide an index.html",
     False, "vulnerable", "create a repository with Pages and this custom domain"),
    ("Heroku", [".herokuapp.com", ".herokudns.com", ".herokussl.com"], r"No such app|herokucdn.com/error-pages/no-such-app.html", True, "edge",
     "add the domain to an app; Heroku now issues per-app DNS targets, verify by hand"),
    ("Shopify", [".myshopify.com", "shops.myshopify.com"], r"Sorry, this shop is currently unavailable|Only one step left!", False, "edge",
     "add the domain to a store (needs the DNS to match)"),
    ("Fastly", [".fastly.net", ".fastlylb.net"], r"Fastly error: unknown domain", False, "edge", "add the domain to a Fastly service"),
    ("Netlify", [".netlify.app", ".netlify.com"], r"Not Found - Request ID", False, "edge", "add the domain to a site"),
    ("Vercel", [".vercel.app", ".vercel-dns.com", ".now.sh"], r"DEPLOYMENT_NOT_FOUND|The deployment could not be found", False, "edge",
     "add the domain to a project (may need TXT verification)"),
    ("Pantheon", [".pantheonsite.io"], r"The gods are wise, but do not know of the site which you seek", False, "vulnerable", "add the domain to a site"),
    ("Tumblr", ["domains.tumblr.com"], r"Whatever you were looking for doesn't currently exist at this address|There's nothing here\.", False, "edge",
     "add the domain to a blog"),
    ("WordPress.com", [".wordpress.com"], r"Do you want to register .*\.wordpress\.com", False, "vulnerable", "register the blog name"),
    ("Ghost", [".ghost.io"], r"Domain error|The thing you were looking for is no longer here", False, "vulnerable", "create a site with the name"),
    ("Surge.sh", [".surge.sh"], r"project not found", False, "vulnerable", "publish a project to the domain"),
    ("Bitbucket", [".bitbucket.io"], r"Repository not found", False, "vulnerable", "create the repository"),
    ("ReadMe.io", [".readme.io"], r"Project doesnt exist\.\.\. yet!", False, "vulnerable", "create a project with the domain"),
    ("HelpJuice", [".helpjuice.com"], r"We could not find what you're looking for", False, "vulnerable", "create a knowledge base"),
    ("Help Scout", [".helpscoutdocs.com"], r"No settings were found for this company:", False, "vulnerable", "add the domain to a docs site"),
    ("JetBrains YouTrack", [".myjetbrains.com"], r"is not a registered InCloud YouTrack", False, "vulnerable", "create the instance"),
    ("ngrok", [".ngrok.io", ".ngrok-free.app", ".ngrok.app"], r"Tunnel .* not found|ERR_NGROK_3200", False, "vulnerable", "start a tunnel with the domain"),
    ("Kinsta", [".kinsta.cloud"], r"No Site For Domain", False, "edge", "add the domain to a site"),
    ("LaunchRock", [".launchrock.com"], r"It looks like you may have taken a wrong turn somewhere", False, "vulnerable", "create a page"),
    ("Pingdom", ["stats.pingdom.com"], r"Sorry, couldn't find the status page", False, "vulnerable", "create a status page"),
    ("SmartJobBoard", [".smartjobboard.com"], r"This job board website is either expired or its domain name is invalid", False, "vulnerable",
     "create a job board"),
    ("Tilda", [".tilda.ws"], r"Please renew your subscription", False, "edge", "add the domain to a project"),
    ("Canny", [".canny.io"], r"Company Not Found|There is no such company", False, "vulnerable", "create a board"),
    ("Frontify", [".frontify.com"], r"404 - Page Not Found.{0,80}Oops", False, "edge", "add the domain"),
    ("Gemfury", [".furyns.com"], r"404: This page could not be found", False, "vulnerable", "create the account"),
    ("Short.io", [".short.io"], r"Link does not exist", False, "vulnerable", "add the domain"),
    ("Worksites", [".worksites.net"], r"Hello! Sorry, but the website you.re looking for doesn.t exist", False, "vulnerable", "create a site"),
    ("Agile CRM", [".agilecrm.com"], r"Sorry, this page is no longer available", False, "vulnerable", "create the account"),
    ("Uberflip", [".uberflip.com"], r"Non-hub domain, The URL you've accessed does not provide a hub", False, "vulnerable", "create a hub"),
    ("Webflow", ["proxy-ssl.webflow.com", "proxy.webflow.com"], r"The page you are looking for doesn't exist or has been moved", False, "edge",
     "add the domain to a site"),
    ("Strikingly", [".s.strikinglydns.com"], r"But if you're looking to build your own website", False, "vulnerable", "add the domain"),
    ("Unbounce", ["unbouncepages.com"], r"The requested URL was not found on this server", False, "edge", "add the domain to a page"),
    ("Zendesk", [".zendesk.com"], r"Help Center Closed", False, "edge", "host mapping needs the account"),
    ("Discourse", [".trydiscourse.com"], None, True, "vulnerable", "create the forum"),
    ("Google Cloud Storage", ["c.storage.googleapis.com"], r"NoSuchBucket|The specified bucket does not exist", False, "vulnerable",
     "create a bucket named like the host"),
    ("Firebase Hosting", [".web.app", ".firebaseapp.com"], r"Site Not Found", False, "edge", "add the domain (needs TXT verification)"),
    ("Google App Engine", [".appspot.com"], r"The requested URL .* was not found on this server", False, "edge", "map the domain (needs verification)"),
    ("Cargo Collective", ["cargocollective.com"], r"404 Not Found", False, "edge", "add the domain"),
    ("Statuspage", [".statuspage.io"], r"You are being <a href=\"https://www.statuspage.io\">redirected", False, "edge", "add the domain"),
    ("Intercom", ["custom.intercom.help"], r"This page is reserved for artistic dogs|Uh oh. That page doesn't exist", False, "edge", "add the domain"),
    ("Teamwork", [".teamwork.com"], r"Oops - We didn't find your site", False, "vulnerable", "create the site"),
    ("Aha!", [".ideas.aha.io"], r"There is no portal here \.\.\. sending you back to Aha!", False, "vulnerable", "create the portal"),
]
DNS_PROVIDERS = [  # (provider, NS host regex) — providers that let anyone create a hosted zone for any name
    ("AWS Route 53", r"\.awsdns-\d+\.(?:com|net|org|co\.uk)$"),
    ("Azure DNS", r"\.azure-dns\.(?:com|net|org|info)$"),
    ("DigitalOcean", r"^ns\d\.digitalocean\.com$"),
    ("Google Cloud DNS", r"^ns-cloud-[a-e]\d\.googledomains\.com$"),
    ("NS1", r"\.nsone\.net$"),
    ("Linode", r"^ns\d\.linode\.com$"),
    ("Vultr", r"^ns\d\.vultr\.com$"),
    ("Hurricane Electric", r"^ns\d\.he\.net$"),
    ("DNSimple", r"\.dnsimple\.com$"),
    ("Gandi LiveDNS", r"\.gandi\.net$"),
]
COLUMNS = [("name", "NAME"), ("type", "TYPE"), ("points_to", "POINTS TO"), ("service", "SERVICE"), ("verdict", "VERDICT"), ("evidence", "EVIDENCE")]


def service_of(target: str):
    t = target.lower().rstrip(".")
    for fp in FINGERPRINTS:
        for suf in fp[1]:
            if t.endswith(suf) or (suf.endswith("-") and suf in t) or (not suf.startswith(".") and t == suf):
                return fp
    return None


def body_match(fp, body: bytes) -> str:
    if not fp or not fp[2]:
        return ""
    m = re.search(fp[2].encode(), body[:200000], re.I | re.S)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(0).decode("utf-8", "replace"))).strip()[:120] if m else ""


def provider_of(ns: str) -> str:
    for name, rx in DNS_PROVIDERS:
        if re.search(rx, ns.lower().rstrip(".")):
            return name
    return ""


class Checker:
    def __init__(self, args, res: recon.Resolver):
        self.args, self.res = args, res
        self.rdap_cache: dict = {}

    def registered(self, name: str):
        if self.args.no_rdap:
            return None
        d = recon.registrable(name)
        if d not in self.rdap_cache:
            self.rdap_cache[d] = recon.rdap_domain(d, self.args.timeout + 10)
        return self.rdap_cache[d]["registered"]

    def http(self, name: str):
        for scheme in ("https", "http"):
            r = web.try_fetch("%s://%s/" % (scheme, name), timeout=self.args.timeout, follow=2, limit=512 << 10)
            if r is not None:
                return r
        return None

    def check(self, name: str):
        rows, finds = [], []
        c = self.res.chain(name)
        if c["cnames"]:
            self.cname(name, c, rows, finds)
        if not self.args.no_ns:
            self.ns(name, rows, finds)
        if not self.args.no_mx:
            self.mx(name, rows, finds)
        if not self.args.no_spf:
            self.spf(name, rows, finds)
        if not rows:
            rows.append({"name": name, "type": "A" if c["a"] else c["rcode"], "points_to": ", ".join(c["a"][:3]), "service": "",
                         "verdict": "ok", "evidence": "", "host": name})
        return rows, finds

    def cname(self, name, c, rows, finds):
        target = c["cnames"][-1]
        fp = None
        for t in reversed(c["cnames"]):
            fp = service_of(t)
            if fp:
                target = t
                break
        svc = fp[0] if fp else ""
        row = {"name": name, "type": "CNAME", "points_to": " → ".join(c["cnames"]), "service": svc, "verdict": "ok", "evidence": "", "host": name}
        rows.append(row)
        dangling = c["rcode"] in ("NXDOMAIN",) and not c["a"]
        if fp and dangling and fp[3]:
            row.update(verdict="VULNERABLE" if fp[4] == "vulnerable" else "possible", evidence="%s does not exist (NXDOMAIN)" % c["cnames"][-1])
            finds.append(self.finding(name, "takeover-cname", fp, row["evidence"], c, "high" if fp[4] == "vulnerable" else "medium"))
            return
        if dangling and not fp:
            reg = self.registered(c["cnames"][-1])
            if reg is False:
                row.update(verdict="VULNERABLE", service="unregistered domain",
                           evidence="%s is not registered" % recon.registrable(c["cnames"][-1]))
                finds.append(core.Finding(
                    name, None, "takeover-cname-unregistered", "%s points to an unregistered domain (%s)" % (name, recon.registrable(c["cnames"][-1])),
                    "critical", "The CNAME chain %s ends in %s, whose domain %s is not registered: anyone can register it and serve any "
                    "content, cookies and certificates for %s." % (" → ".join([name] + c["cnames"]), c["cnames"][-1], recon.registrable(c["cnames"][-1]), name),
                    {"cnames": c["cnames"], "domain": recon.registrable(c["cnames"][-1])},
                    "Delete the CNAME now; if the target is still needed, register the domain."))
            else:
                row.update(verdict="dangling", evidence="%s → NXDOMAIN" % c["cnames"][-1])
                finds.append(core.Finding(
                    name, None, "takeover-cname-dangling", "%s has a dangling CNAME to %s" % (name, c["cnames"][-1]), "medium",
                    "The CNAME target does not resolve (NXDOMAIN) and does not match a known service; whoever can create %s "
                    "takes over %s." % (c["cnames"][-1], name), {"cnames": c["cnames"], "target_registered": reg},
                    "Delete CNAME records that point to decommissioned resources."))
            return
        if not fp:
            return
        r = self.http(name) if c["a"] or not dangling else None
        if r is None:
            if dangling:
                row.update(verdict="dangling", evidence="NXDOMAIN")
            return
        hit = body_match(fp, r.body)
        if hit:
            sev = "high" if fp[4] == "vulnerable" else "medium"
            row.update(verdict="VULNERABLE" if fp[4] == "vulnerable" else "possible", evidence="HTTP %d: %s" % (r.status, hit))
            finds.append(self.finding(name, "takeover-cname", fp, row["evidence"], c, sev))

    def finding(self, name, check, fp, evidence, c, sev):
        state = "takeover is documented for this service" if fp[4] == "vulnerable" else "takeover works for this service only in some setups"
        return core.Finding(
            name, None, check, "Subdomain takeover%s: %s → %s (%s)" % ("" if sev == "high" else " possible", name, c["cnames"][-1], fp[0]), sev,
            "%s points to a %s resource that no longer exists (%s); %s: %s. Whoever claims it serves content, steals cookies scoped to the "
            "parent domain and can obtain certificates for %s." % (name, fp[0], evidence, state, fp[5], name),
            {"cnames": c["cnames"], "service": fp[0], "evidence": evidence, "status": fp[4]},
            "Remove the DNS record, or re-create the %s resource and keep it; delete DNS records before deprovisioning resources." % fp[0])

    def delegation(self, name):
        """NS names delegated for name (not for its parent zone)."""
        m = self.res.query(name, dns.NS)
        if not m:
            return []
        out = [str(rr.data).rstrip(".").lower() for rr in m.answers + m.authority
               if rr.type == dns.NS and rr.name.lower().rstrip(".") == name]
        return sorted(set(out))

    def ns(self, name, rows, finds):
        nss = self.delegation(name)
        if not nss:
            return
        broken, answers = [], {}
        for ns in nss:
            ips = self.res.chain(ns)["a"]
            if not ips:
                broken.append(ns)
                answers[ns] = "no address"
                continue
            m = self.res.query(name, dns.SOA, server=ips[0], rd=False)
            if m is None:
                broken.append(ns)
                answers[ns] = "no answer"
            elif m.rcode in (2, 5) or (m.rcode == 0 and not any(rr.type == dns.SOA for rr in m.answers) and not m.flags & 0x0400):
                broken.append(ns)
                answers[ns] = m.rcode_name if m.rcode else "not authoritative"
            else:
                answers[ns] = "serves the zone"
        row = {"name": name, "type": "NS", "points_to": ", ".join(nss), "service": ", ".join(sorted({provider_of(n) for n in nss} - {""})),
               "verdict": "ok", "evidence": "; ".join("%s: %s" % kv for kv in answers.items()), "host": name}
        rows.append(row)
        if not broken or len(broken) < len(nss):
            return
        prov = sorted({provider_of(n) for n in nss} - {""})
        unreg = [n for n in nss if not self.res.chain(n)["a"] and self.registered(n) is False]
        if unreg:
            row["verdict"] = "VULNERABLE"
            finds.append(core.Finding(
                name, 53, "takeover-ns-unregistered", "%s is delegated to name servers on an unregistered domain" % name, "critical",
                "The delegation of %s names %s; the domain %s is not registered — whoever registers it answers for the whole zone." %
                (name, ", ".join(nss), recon.registrable(unreg[0])), {"nameservers": nss, "unregistered": unreg},
                "Remove the NS delegation or register the domain."))
        elif prov:
            row["verdict"] = "VULNERABLE"
            finds.append(core.Finding(
                name, 53, "takeover-ns", "NS takeover: %s is delegated to %s, which does not serve it" % (name, prov[0]), "high",
                "Every delegated name server (%s) refuses or ignores the zone (%s). %s lets any customer create a hosted zone for "
                "%s; when the new zone lands on these name servers the attacker controls every record under %s." %
                (", ".join(nss), "; ".join("%s: %s" % kv for kv in answers.items()), prov[0], name, name),
                {"nameservers": nss, "answers": answers, "provider": prov[0]},
                "Delete the NS records of the delegation (or re-create the hosted zone and keep it)."))
        else:
            row["verdict"] = "lame"
            finds.append(core.Finding(
                name, 53, "takeover-ns-lame", "Lame delegation: no name server of %s serves it" % name, "medium",
                "Delegated to %s, none of which answers authoritatively (%s)." % (", ".join(nss), "; ".join("%s: %s" % kv for kv in answers.items())),
                {"nameservers": nss, "answers": answers}, "Fix or remove the delegation."))

    def mx(self, name, rows, finds):
        for rec in self.res.records(name, dns.MX):
            if not isinstance(rec, tuple):
                continue
            host = str(rec[1]).rstrip(".").lower()
            if not host:
                continue
            c = self.res.chain(host)
            ok = bool(c["a"])
            row = {"name": name, "type": "MX", "points_to": "%d %s" % (rec[0], host), "service": "", "verdict": "ok" if ok else "dangling",
                   "evidence": "" if ok else "%s → %s" % (host, c["rcode"]), "host": name}
            rows.append(row)
            if ok or c["rcode"] != "NXDOMAIN":
                continue
            reg = self.registered(host)
            sev = "high" if reg is False else "medium"
            if reg is False:
                row["verdict"] = "VULNERABLE"
            finds.append(core.Finding(
                name, 25, "takeover-mx", "Dangling MX for %s: %s does not exist%s" % (name, host, " (unregistered domain)" if reg is False else ""), sev,
                "Mail for %s may be delivered to %s (preference %d), which does not resolve. %s" % (
                    name, host, rec[0], "Its domain %s is not registered: whoever registers it receives the mail — password resets "
                    "included." % recon.registrable(host) if reg is False else "Senders fall back to it when the other MX are down."),
                {"mx": host, "preference": rec[0], "target_registered": reg},
                "Remove MX records that point to retired mail servers."))

    def spf(self, name, rows, finds):
        for txt in self.res.records(name, dns.TXT):
            s = "".join(txt) if isinstance(txt, list) else str(txt)
            if not s.lower().startswith("v=spf1"):
                continue
            for mech in re.findall(r"(?:include:|redirect=)([^\s]+)", s, re.I):
                d = mech.rstrip(".").lower()
                c = self.res.chain(d)
                txts = self.res.records(d, dns.TXT)
                if txts or c["rcode"] == "NOERROR":
                    continue
                reg = self.registered(d)
                if reg is False:
                    rows.append({"name": name, "type": "SPF", "points_to": d, "service": "", "verdict": "VULNERABLE",
                                 "evidence": "include of an unregistered domain", "host": name})
                    finds.append(core.Finding(
                        name, None, "takeover-spf-include", "SPF of %s includes an unregistered domain (%s)" % (name, d), "high",
                        "The SPF record (%s) includes %s, which is not registered: whoever registers it can publish an SPF record that "
                        "authorises their own servers to send mail as %s." % (s[:200], d, name), {"spf": s, "include": d},
                        "Remove the include from the SPF record."))


async def run(args) -> int:
    web.setup(args)
    servers = args.resolver and [r for x in args.resolver for r in x.split(",")] or None
    res = recon.Resolver(servers, args.timeout, 2)
    names = web.load_domains(args)
    if not names:
        raise core.TargetError("no names given")
    ch = Checker(args, res)
    report = core.Report("takeovercheck", __version__, targets=len(names))
    out = await core.run_all(names, ch.check, args.concurrency, args.rate, not args.quiet, "names")
    for r in out:
        if r:
            rows, finds = r
            report.results += [x for x in rows if args.all or x["verdict"] != "ok"]
            report.findings += finds
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("takeovercheck", "Subdomain takeover: dangling CNAMEs to cloud / SaaS services (%d fingerprints), CNAMEs and name "
                         "servers on unregistered domains, NS delegations no provider serves, dangling MX, SPF includes of unregistered "
                         "domains." % len(FINGERPRINTS), __version__,
                         epilog="examples:\n  takeovercheck --from subdomainhunt.json -o takeover.json\n"
                                "  takeovercheck -iL names.txt --resolver 1.1.1.1\n  takeovercheck shop.example.com --all")
    web.add_web_args(p)
    g = p.add_argument_group("checks")
    g.add_argument("--no-ns", action="store_true", help="skip NS delegation checks")
    g.add_argument("--no-mx", action="store_true", help="skip MX checks")
    g.add_argument("--no-spf", action="store_true", help="skip SPF include checks")
    g.add_argument("--no-rdap", action="store_true", help="do not ask RDAP whether target domains are registered")
    g.add_argument("--all", action="store_true", help="list names without issues too")
    p.set_defaults(concurrency=32, timeout=6.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
