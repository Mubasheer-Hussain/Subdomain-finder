#!/usr/bin/env python3
"""
Subdomain Finder Tool xyzzz
For legitimate security research and authorized bug bounty programs only.
"""

import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

class SubdomainFinder:
    def __init__(self, domain, wordlist_file=None, threads=50, timeout=3):
        self.domain = domain
        self.threads = threads
        self.timeout = timeout
        self.active_subdomains = []
        self.lock = threading.Lock()
        
        # Default wordlist if none provided
        self.default_wordlist = [
            'www', 'mail', 'ftp', 'admin', 'test', 'dev', 'staging', 'api',
            'app', 'blog', 'shop', 'store', 'secure', 'vpn', 'remote',
            'portal', 'dashboard', 'panel', 'cpanel', 'webmail', 'email',
            'smtp', 'pop', 'imap', 'ns1', 'ns2', 'dns', 'mx', 'cdn',
            'static', 'img', 'images', 'css', 'js', 'assets', 'media',
            'upload', 'download', 'files', 'docs', 'support', 'help',
            'forum', 'community', 'social', 'mobile', 'm', 'wap',
            'beta', 'alpha', 'demo', 'sandbox', 'preview', 'old',
            'new', 'v1', 'v2', 'api-v1', 'api-v2', 'internal',
            'private', 'secret', 'hidden', 'backup', 'temp', 'tmp'
        ]
        
        if wordlist_file:
            self.wordlist = self.load_wordlist(wordlist_file)
        else:
            self.wordlist = self.default_wordlist
    
    def load_wordlist(self, filename):
        """Load wordlist from file"""
        try:
            with open(filename, 'r') as f:
                return [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"[!] Wordlist file {filename} not found. Using default wordlist.")
            return self.default_wordlist
    
    def check_subdomain(self, subdomain):
        """Check if subdomain resolves to an IP address"""
        full_domain = f"{subdomain}.{self.domain}"
        
        try:
            # Set socket timeout
            socket.setdefaulttimeout(self.timeout)
            
            # Try to resolve the domain
            ip = socket.gethostbyname(full_domain)
            
            with self.lock:
                self.active_subdomains.append({
                    'subdomain': full_domain,
                    'ip': ip
                })
            
            print(f"[+] Found: {full_domain} -> {ip}")
            return True
            
        except socket.gaierror:
            # Domain doesn't resolve
            return False
        except Exception as e:
            print(f"[!] Error checking {full_domain}: {e}")
            return False
    
    def run_scan(self):
        """Run the subdomain enumeration"""
        print(f"[*] Starting subdomain enumeration for: {self.domain}")
        print(f"[*] Using {len(self.wordlist)} subdomains with {self.threads} threads")
        print(f"[*] Timeout: {self.timeout} seconds")
        print("-" * 60)
        
        start_time = time.time()
        
        # Use ThreadPoolExecutor for concurrent DNS lookups
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # Submit all tasks
            future_to_subdomain = {
                executor.submit(self.check_subdomain, subdomain): subdomain 
                for subdomain in self.wordlist
            }
            
            # Process completed tasks
            for future in as_completed(future_to_subdomain):
                subdomain = future_to_subdomain[future]
                try:
                    future.result()
                except Exception as exc:
                    print(f"[!] {subdomain} generated an exception: {exc}")
        
        end_time = time.time()
        
        print("\n" + "=" * 60)
        print(f"[*] Scan completed in {end_time - start_time:.2f} seconds")
        print(f"[*] Found {len(self.active_subdomains)} active subdomains")
        
        if self.active_subdomains:
            print("\n[+] Active Subdomains:")
            for result in sorted(self.active_subdomains, key=lambda x: x['subdomain']):
                print(f"    {result['subdomain']} -> {result['ip']}")
        
        return self.active_subdomains
    
    def save_results(self, filename="active_subdomains.txt"):
        """Save results to file"""
        if self.active_subdomains:
            with open(filename, 'w') as f:
                for result in sorted(self.active_subdomains, key=lambda x: x['subdomain']):
                    f.write(f"{result['subdomain']},{result['ip']}\n")
            print(f"[*] Results saved to {filename}")

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 subdomain_finder.py <domain> [wordlist_file] [threads] [timeout]")
        print("Example: python3 subdomain_finder.py example.com")
        print("Example: python3 subdomain_finder.py example.com wordlist.txt 100 5")
        sys.exit(1)
    
    domain = sys.argv[1]
    wordlist_file = sys.argv[2] if len(sys.argv) > 2 else None
    threads = int(sys.argv[3]) if len(sys.argv) > 3 else 50
    timeout = int(sys.argv[4]) if len(sys.argv) > 4 else 3
    
    # Validate domain format
    if not domain or '.' not in domain:
        print("[!] Please provide a valid domain name")
        sys.exit(1)
    
    # Create and run subdomain finder
    finder = SubdomainFinder(domain, wordlist_file, threads, timeout)
    results = finder.run_scan()
    
    # Save results
    if results:
        finder.save_results(f"{domain}_subdomains.txt")

if __name__ == "__main__":
    main()