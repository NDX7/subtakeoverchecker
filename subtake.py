import dns.resolver
import requests
import urllib3

# Disable SSL warnings for mass scanning
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Common fingerprints for unclaimed services
FINGERPRINTS = {
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "herokuhosted.com/errors/not-found",
    "amazonaws.com": "The specified bucket does not exist",
    "azurewebsites.net": "404 Web Site not found",
    "zendesk.com": "Help Center Closed",
    "shopify.com": "Sorry, this shop is currently unavailable",
    "bitbucket.io": "Repository not found",
    "unbounce.com": "The requested page was not found",
    "ghost.io": "The thing you were looking for is no longer here",
}

def check_takeover(subdomain):
    print(f"[*] Checking {subdomain}...")
    
    try:
        # 1. DNS Check: Find the CNAME
        answers = dns.resolver.resolve(subdomain, 'CNAME')
        for rdata in answers:
            target = str(rdata.target).lower()
            print(f"  [>] CNAME: {target}")

            # 2. Signature Check: Does the CNAME match a known provider?
            for provider, signature in FINGERPRINTS.items():
                if provider in target:
                    # 3. HTTP Check: Is the service actually unclaimed?
                    try:
                        response = requests.get(f"http://{subdomain}", timeout=5, verify=False)
                        if signature.lower() in response.text.lower():
                            return f"  [!!!] POTENTIAL TAKEOVER: {subdomain} -> {target}"
                    except Exception:
                        return f"  [?] Connection failed but CNAME exists: {target}"
    
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        pass
    except Exception as e:
        return f"  [!] DNS Error: {e}"
    
    return None

def main(file_path):
    with open(file_path, 'r') as f:
        subdomains = [line.strip() for line in f if line.strip()]
    
    results = []
    for sub in subdomains:
        res = check_takeover(sub)
        if res:
            results.append(res)
    
    print("\n--- Summary ---")
    if not results:
        print("No obvious vulnerabilities found.")
    for r in results:
        print(r)

if __name__ == "__main__":
    # Create a 'subs.txt' with your list of subdomains
    main('subdomainss.txt')
