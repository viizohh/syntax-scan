#!/usr/bin/env python3
"""
Security Scanner - Core scanning engine
No database storage - results returned in-memory only
"""

import socket
import subprocess
import ssl
from datetime import datetime
from typing import Dict, List
import http.client


class SecurityScanner:
    """Main scanner class - runs all security checks"""

    def __init__(self, domain: str):
        self.domain = domain.lower().strip()
        self.scan_id = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.results = {
            "domain": self.domain,
            "scan_id": self.scan_id,
            "scan_date": datetime.now().isoformat(),
            "findings": [],
            "metadata": {
                "subdomains": [],
                "dns_records": {},
                "technologies": [],
                "cloud_services": []
            }
        }

    def scan_all(self) -> Dict:
        """Run all security checks"""
        print(f"[*] Scanning {self.domain}...")

        # Run all scanners
        self._scan_dns()
        self._scan_security_headers()
        self._scan_tls_certificate()
        self._scan_email_security()
        self._scan_ports()
        self._scan_exposed_files()
        self._scan_admin_panels()

        # Calculate summary stats
        self.results["summary"] = self._generate_summary()

        return self.results

    def _scan_dns(self):
        """DNS enumeration and analysis"""
        print("[*] Checking DNS records...")

        # Common subdomains
        subdomains = [
            'www', 'mail', 'api', 'admin', 'login', 'ftp', 'smtp',
            'pop', 'webmail', 'dev', 'staging', 'test', 'mobile',
            'cdn', 'static', 'blog', 'shop', 'store', 'vpn'
        ]

        found_subdomains = []
        for sub in subdomains:
            fqdn = f"{sub}.{self.domain}"
            try:
                ip = socket.gethostbyname(fqdn)
                found_subdomains.append({"subdomain": fqdn, "ip": ip})
            except:
                pass

        self.results["metadata"]["subdomains"] = found_subdomains

        # Get DNS records
        record_types = ['A', 'MX', 'TXT', 'NS']
        for rtype in record_types:
            try:
                result = subprocess.run(
                    ['dig', self.domain, rtype, '+short'],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                if result.stdout.strip():
                    self.results["metadata"]["dns_records"][rtype] = result.stdout.strip().split('\n')
            except:
                pass

        # Detect cloud services from subdomains
        self._detect_cloud_services_from_hostnames()

    def _detect_cloud_services_from_hostnames(self):
        """Detect cloud provider services from hostname patterns"""
        print("[*] Detecting cloud infrastructure from hostnames...")

        # Cloud provider patterns
        cloud_patterns = {
            'AWS': [
                (r'\.s3\.amazonaws\.com$', 'S3 Bucket'),
                (r'\.s3-.*\.amazonaws\.com$', 'S3 Bucket (Regional)'),
                (r'\.cloudfront\.net$', 'CloudFront CDN'),
                (r'\.elb\.amazonaws\.com$', 'Elastic Load Balancer'),
                (r'\.ec2\.amazonaws\.com$', 'EC2 Instance'),
                (r'\.rds\.amazonaws\.com$', 'RDS Database'),
            ],
            'Azure': [
                (r'\.blob\.core\.windows\.net$', 'Blob Storage'),
                (r'\.azurewebsites\.net$', 'App Service'),
                (r'\.cloudapp\.azure\.com$', 'Cloud Service'),
                (r'\.database\.windows\.net$', 'SQL Database'),
            ],
            'GCP': [
                (r'\.storage\.googleapis\.com$', 'Cloud Storage'),
                (r'\.appspot\.com$', 'App Engine'),
                (r'\.run\.app$', 'Cloud Run'),
            ],
            'Cloudflare': [
                (r'\.cloudflare\.com$', 'Cloudflare Service'),
            ]
        }

        import re
        detected = set()  # Avoid duplicates

        # Check each subdomain against patterns
        for subdomain_info in self.results["metadata"]["subdomains"]:
            hostname = subdomain_info["subdomain"]

            for provider, patterns in cloud_patterns.items():
                for pattern, service_type in patterns:
                    if re.search(pattern, hostname):
                        detection_key = f"{provider}:{service_type}:{hostname}"
                        if detection_key not in detected:
                            detected.add(detection_key)
                            self.results["metadata"]["cloud_services"].append({
                                "provider": provider,
                                "service": service_type,
                                "hostname": hostname,
                                "source": "hostname_pattern"
                            })
                            print(f"  [+] Detected {provider} {service_type}: {hostname}")

    def _detect_cloud_services_from_headers(self, headers: dict):
        """Detect cloud provider from HTTP response headers"""

        detected = set()  # Avoid duplicates

        # Check for cloud provider headers
        cloud_headers = {
            'AWS': [
                ('x-amz-', 'AWS Service'),
                ('x-amzn-', 'AWS Service'),
            ],
            'Azure': [
                ('x-azure-', 'Azure Service'),
                ('x-ms-', 'Microsoft Service'),
            ],
            'Cloudflare': [
                ('cf-', 'Cloudflare CDN'),
            ]
        }

        for provider, header_patterns in cloud_headers.items():
            for header_prefix, service_type in header_patterns:
                for header_name in headers.keys():
                    if header_name.startswith(header_prefix):
                        detection_key = f"{provider}:{service_type}:{header_name}"
                        if detection_key not in detected:
                            detected.add(detection_key)
                            # Check if already exists from hostname detection
                            exists = any(
                                cs['provider'] == provider and cs['source'] == 'http_header'
                                for cs in self.results["metadata"]["cloud_services"]
                            )
                            if not exists:
                                self.results["metadata"]["cloud_services"].append({
                                    "provider": provider,
                                    "service": service_type,
                                    "header": header_name,
                                    "source": "http_header"
                                })
                                print(f"  [+] Detected {provider} via header: {header_name}")

    def _scan_security_headers(self):
        """Check HTTP security headers"""
        print("[*] Analyzing security headers...")

        required_headers = {
            'strict-transport-security': {'severity': 'MEDIUM', 'min_value': 31536000},
            'content-security-policy': {'severity': 'MEDIUM'},
            'x-frame-options': {'severity': 'MEDIUM'},
            'x-content-type-options': {'severity': 'LOW'},
            'referrer-policy': {'severity': 'LOW'},
            'permissions-policy': {'severity': 'LOW'}
        }

        try:
            context = ssl.create_default_context()
            conn = http.client.HTTPSConnection(self.domain, timeout=10, context=context)
            conn.request("HEAD", "/")
            response = conn.getresponse()
            headers = {k.lower(): v for k, v in response.getheaders()}

            # Detect server technology
            if 'server' in headers:
                self.results["metadata"]["technologies"].append(
                    {"type": "server", "name": headers['server']}
                )

            # Detect cloud services from headers
            self._detect_cloud_services_from_headers(headers)

            # Check each required header
            for header_name, config in required_headers.items():
                if header_name not in headers:
                    self.results["findings"].append({
                        'id': f"HDR-{len(self.results['findings']) + 1:03d}",
                        'type': 'missing_security_header',
                        'severity': config['severity'],
                        'header': header_name,
                        'description': f"Missing {header_name} security header",
                        'remediation': self._get_header_remediation(header_name)
                    })
                else:
                    # HSTS validation
                    if header_name == 'strict-transport-security':
                        value = headers[header_name]
                        try:
                            max_age = int(value.split('max-age=')[1].split(';')[0])
                            if max_age < config['min_value']:
                                self.results["findings"].append({
                                    'id': f"HDR-{len(self.results['findings']) + 1:03d}",
                                    'type': 'weak_hsts',
                                    'severity': 'MEDIUM',
                                    'current_value': f"{max_age} seconds",
                                    'recommended_value': f"{config['min_value']} seconds (1 year)",
                                    'description': f"HSTS max-age too short",
                                    'remediation': 'Increase HSTS max-age to at least 1 year (31536000 seconds)'
                                })
                        except:
                            pass

                    # CSP validation
                    elif header_name == 'content-security-policy':
                        value = headers[header_name].lower()
                        if 'unsafe-inline' in value or 'unsafe-eval' in value:
                            self.results["findings"].append({
                                'id': f"HDR-{len(self.results['findings']) + 1:03d}",
                                'type': 'weak_csp',
                                'severity': 'MEDIUM',
                                'description': 'CSP contains unsafe-inline or unsafe-eval directives',
                                'remediation': 'Remove unsafe directives and use nonces or hashes instead'
                            })

            conn.close()

        except Exception as e:
            self.results["findings"].append({
                'id': f"ERR-{len(self.results['findings']) + 1:03d}",
                'type': 'scan_error',
                'severity': 'INFO',
                'description': f"Could not check security headers: {str(e)}"
            })

    def _scan_tls_certificate(self):
        """Analyze TLS certificate"""
        print("[*] Checking TLS certificate...")

        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()

                    # Check expiration
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_until_expiry = (not_after - datetime.now()).days

                    if days_until_expiry < 0:
                        self.results["findings"].append({
                            'id': f"TLS-{len(self.results['findings']) + 1:03d}",
                            'type': 'cert_expired',
                            'severity': 'CRITICAL',
                            'days_past': abs(days_until_expiry),
                            'description': f"Certificate EXPIRED {abs(days_until_expiry)} days ago",
                            'remediation': 'Renew TLS certificate immediately'
                        })
                    elif days_until_expiry < 30:
                        self.results["findings"].append({
                            'id': f"TLS-{len(self.results['findings']) + 1:03d}",
                            'type': 'cert_expiring_soon',
                            'severity': 'HIGH',
                            'days_remaining': days_until_expiry,
                            'description': f"Certificate expires in {days_until_expiry} days",
                            'remediation': 'Renew certificate before expiration'
                        })

                    # Check for legacy roots
                    issuer = dict(x[0] for x in cert['issuer'])
                    issuer_cn = issuer.get('commonName', '')

                    if 'G1' in issuer_cn and ('DigiCert' in issuer_cn or 'GeoTrust' in issuer_cn):
                        distrust_date = datetime(2026, 4, 15)
                        if datetime.now() > distrust_date:
                            self.results["findings"].append({
                                'id': f"TLS-{len(self.results['findings']) + 1:03d}",
                                'type': 'legacy_root_distrusted',
                                'severity': 'CRITICAL',
                                'issuer': issuer_cn,
                                'description': 'Certificate uses distrusted G1 root - browsers showing warnings',
                                'remediation': 'Replace with certificate from DigiCert G2+ root immediately'
                            })

                    # Check protocol version
                    protocol = ssock.version()
                    if protocol in ['TLSv1', 'TLSv1.1']:
                        self.results["findings"].append({
                            'id': f"TLS-{len(self.results['findings']) + 1:03d}",
                            'type': 'weak_tls_version',
                            'severity': 'HIGH',
                            'protocol': protocol,
                            'description': f"Weak TLS version: {protocol}",
                            'remediation': 'Disable TLS 1.0/1.1 and use TLS 1.2+ only'
                        })

        except Exception as e:
            self.results["findings"].append({
                'id': f"ERR-{len(self.results['findings']) + 1:03d}",
                'type': 'scan_error',
                'severity': 'INFO',
                'description': f"TLS check failed: {str(e)}"
            })

    def _scan_email_security(self):
        """Check email authentication (DMARC/SPF)"""
        print("[*] Checking email security...")

        # DMARC
        try:
            result = subprocess.run(
                ['dig', f'_dmarc.{self.domain}', 'TXT', '+short'],
                capture_output=True,
                text=True,
                timeout=10
            )
            dmarc = result.stdout.strip().strip('"')

            if not dmarc:
                self.results["findings"].append({
                    'id': f"EML-{len(self.results['findings']) + 1:03d}",
                    'type': 'no_dmarc',
                    'severity': 'MEDIUM',
                    'description': 'No DMARC policy configured',
                    'remediation': 'Configure DMARC policy to prevent email spoofing'
                })
            elif 'p=none' in dmarc:
                self.results["findings"].append({
                    'id': f"EML-{len(self.results['findings']) + 1:03d}",
                    'type': 'weak_dmarc',
                    'severity': 'MEDIUM',
                    'policy': 'none',
                    'description': 'DMARC policy set to "none" (monitoring only)',
                    'remediation': 'Gradually move to p=quarantine then p=reject'
                })
        except:
            pass

        # SPF
        try:
            result = subprocess.run(
                ['dig', self.domain, 'TXT', '+short'],
                capture_output=True,
                text=True,
                timeout=10
            )

            spf_found = False
            for line in result.stdout.split('\n'):
                if 'v=spf1' in line:
                    spf_found = True
                    if '+all' in line:
                        self.results["findings"].append({
                            'id': f"EML-{len(self.results['findings']) + 1:03d}",
                            'type': 'weak_spf',
                            'severity': 'HIGH',
                            'description': 'SPF ends with +all (allows any server)',
                            'remediation': 'Change SPF to end with -all or ~all'
                        })

            if not spf_found:
                self.results["findings"].append({
                    'id': f"EML-{len(self.results['findings']) + 1:03d}",
                    'type': 'no_spf',
                    'severity': 'HIGH',
                    'description': 'No SPF record configured',
                    'remediation': 'Add SPF record to DNS to prevent email spoofing'
                })
        except:
            pass

    def _scan_ports(self):
        """Comprehensive port scanning"""
        print("[*] Scanning common ports...")

        # Extended port list with severity classification
        port_list = [
            # Critical database exposure
            (3306, 'MySQL', 'CRITICAL', 'Database server'),
            (5432, 'PostgreSQL', 'CRITICAL', 'Database server'),
            (27017, 'MongoDB', 'CRITICAL', 'NoSQL database'),
            (6379, 'Redis', 'CRITICAL', 'In-memory database'),
            (9200, 'Elasticsearch', 'CRITICAL', 'Search engine'),
            (5984, 'CouchDB', 'CRITICAL', 'NoSQL database'),
            (7000, 'Cassandra', 'CRITICAL', 'Database'),

            # High risk legacy/unencrypted protocols
            (21, 'FTP', 'HIGH', 'File transfer'),
            (23, 'Telnet', 'HIGH', 'Remote shell'),
            (69, 'TFTP', 'HIGH', 'Trivial file transfer'),
            (161, 'SNMP', 'HIGH', 'Network management'),
            (512, 'rexec', 'HIGH', 'Remote execution'),
            (513, 'rlogin', 'HIGH', 'Remote login'),
            (514, 'rsh', 'HIGH', 'Remote shell'),

            # Medium risk - management interfaces
            (8080, 'HTTP-Alt', 'MEDIUM', 'Alternative HTTP'),
            (8443, 'HTTPS-Alt', 'MEDIUM', 'Alternative HTTPS'),
            (9090, 'Management', 'MEDIUM', 'Admin panel'),
            (10000, 'Webmin', 'MEDIUM', 'Server admin'),
            (5900, 'VNC', 'HIGH', 'Remote desktop'),
            (3389, 'RDP', 'MEDIUM', 'Remote desktop'),

            # Common web servers (informational if not 80/443)
            (8000, 'HTTP-Dev', 'LOW', 'Development server'),
            (8888, 'HTTP-Alt', 'LOW', 'Alternative HTTP'),
            (3000, 'Node.js', 'LOW', 'Web application'),
            (4000, 'Development', 'LOW', 'Dev server'),
            (5000, 'Flask/Dev', 'LOW', 'Development server'),

            # Docker/Container management
            (2375, 'Docker', 'CRITICAL', 'Container management'),
            (2376, 'Docker-TLS', 'HIGH', 'Container management'),

            # Message queues
            (5672, 'RabbitMQ', 'MEDIUM', 'Message queue'),
            (9092, 'Kafka', 'MEDIUM', 'Message broker'),

            # Always scan standard ports
            (80, 'HTTP', 'INFO', 'Web server'),
            (443, 'HTTPS', 'INFO', 'Secure web server'),
            (22, 'SSH', 'INFO', 'Secure shell'),
            (25, 'SMTP', 'INFO', 'Mail server'),
        ]

        try:
            ip = socket.gethostbyname(self.domain)
            open_ports = []

            for port, service, severity, description in port_list:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1)
                result = s.connect_ex((ip, port))

                if result == 0:
                    # Port is open - try to grab banner
                    banner = self._grab_banner(ip, port)

                    open_ports.append({
                        'port': port,
                        'service': service,
                        'banner': banner
                    })

                    # Only report non-standard ports or risky services
                    if severity not in ['INFO'] or port not in [80, 443, 22]:
                        finding = {
                            'id': f"PRT-{len(self.results['findings']) + 1:03d}",
                            'type': 'exposed_service',
                            'severity': severity,
                            'port': port,
                            'service': service,
                            'description': f'{description} ({service}) exposed on port {port}',
                            'remediation': f'Restrict port {port} to trusted IPs or use VPN'
                        }

                        if banner:
                            finding['banner'] = banner
                            finding['description'] += f' - Banner: {banner[:50]}'

                        self.results["findings"].append(finding)

                s.close()

            # Store all open ports in metadata
            if open_ports:
                self.results["metadata"]["open_ports"] = open_ports

        except Exception as e:
            pass

    def _grab_banner(self, ip: str, port: int) -> str:
        """Attempt to grab service banner"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect((ip, port))

            # Try sending HTTP request for web ports
            if port in [80, 443, 8080, 8443, 8000, 8888, 3000, 4000, 5000]:
                s.send(b'HEAD / HTTP/1.0\r\n\r\n')

            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            s.close()

            # Extract just the first line (usually most informative)
            if banner:
                return banner.split('\n')[0][:100]
            return ''
        except:
            return ''

    def _scan_exposed_files(self):
        """Check for exposed sensitive files"""
        print("[*] Checking for exposed sensitive files...")

        # Format: (path, severity_if_200, severity_if_403, description)
        sensitive_paths = [
            ('/.git/HEAD', 'CRITICAL', 'INFO', 'Git repository'),
            ('/.git/config', 'CRITICAL', 'INFO', 'Git config'),
            ('/.env', 'CRITICAL', 'INFO', 'Environment file'),
            ('/.aws/credentials', 'CRITICAL', 'INFO', 'AWS credentials'),
            ('/config.php', 'HIGH', 'INFO', 'PHP config file'),
            ('/wp-config.php', 'HIGH', 'INFO', 'WordPress config'),
            ('/web.config', 'HIGH', 'INFO', 'IIS config'),
            ('/.htaccess', 'MEDIUM', 'INFO', 'Apache config'),
            ('/backup.sql', 'CRITICAL', 'INFO', 'Database backup'),
            ('/database.sql', 'CRITICAL', 'INFO', 'Database dump'),
            ('/phpinfo.php', 'HIGH', 'LOW', 'PHPInfo page'),
            ('/server-status', 'HIGH', 'LOW', 'Apache status page'),
            ('/.DS_Store', 'LOW', 'INFO', 'macOS metadata file'),
        ]

        try:
            context = ssl.create_default_context()
            for path, severity_200, severity_403, file_type in sensitive_paths:
                try:
                    conn = http.client.HTTPSConnection(self.domain, timeout=5, context=context)
                    conn.request("HEAD", path)
                    response = conn.getresponse()

                    # Ignore redirects - only check direct responses
                    if response.status in [301, 302, 303, 307, 308]:
                        conn.close()
                        continue

                    if response.status == 200:
                        # File is ACCESSIBLE - critical security issue
                        self.results["findings"].append({
                            'id': f"EXP-{len(self.results['findings']) + 1:03d}",
                            'type': 'exposed_file',
                            'severity': severity_200,
                            'path': path,
                            'status_code': response.status,
                            'description': f'{file_type} publicly accessible (downloadable)',
                            'remediation': f'URGENT: Remove {path} or block public access immediately'
                        })
                    elif response.status == 403:
                        # File exists but is BLOCKED - just information disclosure
                        self.results["findings"].append({
                            'id': f"EXP-{len(self.results['findings']) + 1:03d}",
                            'type': 'file_exists_blocked',
                            'severity': severity_403,
                            'path': path,
                            'status_code': response.status,
                            'description': f'{file_type} exists but access is blocked (403)',
                            'remediation': f'Consider removing {path} entirely to prevent information disclosure'
                        })

                    conn.close()
                except:
                    pass
        except:
            pass

    def _scan_admin_panels(self):
        """Check for publicly accessible admin panels"""
        print("[*] Checking for exposed admin panels...")

        admin_paths = [
            ('/admin', 'Admin panel'),
            ('/administrator', 'Administrator panel'),
            ('/wp-admin', 'WordPress admin'),
            ('/wp-login.php', 'WordPress login'),
            ('/phpmyadmin', 'phpMyAdmin'),
            ('/adminer.php', 'Adminer'),
            ('/cpanel', 'cPanel'),
            ('/webmail', 'Webmail'),
            ('/admin.php', 'Admin script'),
            ('/login', 'Login page'),
        ]

        try:
            context = ssl.create_default_context()
            for path, panel_name in admin_paths:
                try:
                    conn = http.client.HTTPSConnection(self.domain, timeout=5, context=context)
                    conn.request("HEAD", path)
                    response = conn.getresponse()

                    # Ignore redirects - only check direct responses
                    if response.status in [301, 302, 303, 307, 308]:
                        conn.close()
                        continue

                    # 200 = accessible without auth (HIGH)
                    # 401/403 = exists but protected (MEDIUM - still reveals location)
                    if response.status == 200:
                        self.results["findings"].append({
                            'id': f"ADM-{len(self.results['findings']) + 1:03d}",
                            'type': 'exposed_admin_panel',
                            'severity': 'HIGH',
                            'path': path,
                            'panel': panel_name,
                            'description': f'{panel_name} publicly accessible at {path}',
                            'remediation': f'Restrict {path} to VPN/whitelist or add authentication'
                        })
                    elif response.status in [401, 403]:
                        self.results["findings"].append({
                            'id': f"ADM-{len(self.results['findings']) + 1:03d}",
                            'type': 'discoverable_admin_panel',
                            'severity': 'MEDIUM',
                            'path': path,
                            'panel': panel_name,
                            'description': f'{panel_name} discoverable at {path} (protected)',
                            'remediation': f'Consider moving {path} to non-standard location or use VPN'
                        })

                    conn.close()
                except:
                    pass
        except:
            pass

    def _generate_summary(self) -> Dict:
        """Generate summary statistics"""
        findings = self.results["findings"]

        severity_counts = {
            'CRITICAL': len([f for f in findings if f.get('severity') == 'CRITICAL']),
            'HIGH': len([f for f in findings if f.get('severity') == 'HIGH']),
            'MEDIUM': len([f for f in findings if f.get('severity') == 'MEDIUM']),
            'LOW': len([f for f in findings if f.get('severity') == 'LOW']),
            'INFO': len([f for f in findings if f.get('severity') == 'INFO'])
        }

        # Determine overall risk level
        if severity_counts['CRITICAL'] > 0:
            risk_level = 'CRITICAL'
        elif severity_counts['HIGH'] >= 3:
            risk_level = 'HIGH'
        elif severity_counts['HIGH'] > 0 or severity_counts['MEDIUM'] >= 5:
            risk_level = 'MEDIUM'
        elif severity_counts['MEDIUM'] > 0 or severity_counts['LOW'] > 0:
            risk_level = 'LOW'
        else:
            risk_level = 'GOOD'

        return {
            'total_findings': len(findings),
            'severity_counts': severity_counts,
            'risk_level': risk_level,
            'subdomains_found': len(self.results["metadata"]["subdomains"])
        }

    @staticmethod
    def _get_header_remediation(header_name: str) -> str:
        """Get remediation advice for missing headers"""
        remediation = {
            'strict-transport-security': 'Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
            'content-security-policy': 'Add CSP header with appropriate directives for your application',
            'x-frame-options': 'Add header: X-Frame-Options: DENY or SAMEORIGIN',
            'x-content-type-options': 'Add header: X-Content-Type-Options: nosniff',
            'referrer-policy': 'Add header: Referrer-Policy: strict-origin-when-cross-origin',
            'permissions-policy': 'Add header: Permissions-Policy: geolocation=(), microphone=()'
        }
        return remediation.get(header_name, 'Configure appropriate security header')


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        scanner = SecurityScanner(sys.argv[1])
        results = scanner.scan_all()
        import json
        print(json.dumps(results, indent=2))
    else:
        print("Usage: python scanner.py <domain>")
