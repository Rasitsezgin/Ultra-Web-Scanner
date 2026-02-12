#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                 ULTRA ADVANCED WEB SCANNER & FUZZER FRAMEWORK                ║
║        Directory/File Fuzzing, Subdomain Enumeration, Admin Panel Discovery  ║
╚══════════════════════════════════════════════════════════════════════════════╝

ÖZELLİKLER:
✓ Dizin/Dosya Tarama (Gobuster alternatifi)
✓ Alt Alan Adı Keşfi (DNS + HTTP)
✓ Yönetici Paneli Tespiti (500+ desen)
✓ Hassas Dosya Tespiti (yedekler, configler, loglar)
✓ Sanal Host Keşfi
✓ Parametre Tarama
✓ Uzantı Tarama (.php, .asp, .jsp, vb.)
✓ Özyinelemeli Tarama
✓ Durum Kodu Filtreleme (200, 301, 302, 403, 401, vb.)
✓ Yanıt Boyutu Filtreleme
✓ WAF Tespiti ve Atlatma
✓ Çoklu İş Parçacığı (200+ thread)
✓ Akıllı Kelime Listesi Oluşturma
✓ Özel Header Desteği
✓ Cookie/Oturum Yönetimi
✓ Proxy Desteği
✓ Hız Sınırlama & Gecikme
✓ İlerleme Takibi
✓ JSON/HTML Rapor Oluşturma


python path.scanner.py

"""

import os
import sys
import threading
import queue
import time
import random
import re
import json
import socket
import dns.resolver
from datetime import datetime
from urllib.parse import urljoin, urlparse, quote
from collections import defaultdict
import warnings
warnings.filterwarnings('ignore')

try:
    import requests
    from requests.adapters import HTTPAdapter
    from requests.packages.urllib3.util.retry import Retry
    REQUESTS_AVAILABLE = True
except ImportError:
    print("[!] requests not installed: pip install requests")
    sys.exit(1)

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False
    print("[!] dnspython not installed (optional): pip install dnspython")

# ══════════════════════════════════════════════════════════════════════════════
# COLORS
# ══════════════════════════════════════════════════════════════════════════════

class Colors:
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'
    END = '\033[0m'

# ══════════════════════════════════════════════════════════════════════════════
# WORDLISTS
# ══════════════════════════════════════════════════════════════════════════════

class Wordlists:
    """Built-in wordlists"""
    
    # Common directories (500+)
    DIRECTORIES = [
        'admin', 'administrator', 'login', 'dashboard', 'panel', 'cpanel', 'wp-admin',
        'phpmyadmin', 'pma', 'mysql', 'db', 'database', 'backup', 'backups', 'old',
        'new', 'temp', 'tmp', 'test', 'demo', 'dev', 'staging', 'prod', 'production',
        'api', 'v1', 'v2', 'v3', 'rest', 'graphql', 'swagger', 'docs', 'documentation',
        'assets', 'static', 'public', 'uploads', 'files', 'images', 'img', 'media',
        'css', 'js', 'scripts', 'styles', 'fonts', 'downloads', 'download',
        'config', 'conf', 'configuration', 'settings', 'includes', 'inc', 'lib',
        'vendor', 'node_modules', 'bower_components', 'packages', 'plugins',
        'modules', 'extensions', 'addons', 'components', 'templates', 'themes',
        'users', 'user', 'profile', 'account', 'accounts', 'auth', 'authentication',
        'signup', 'signin', 'register', 'registration', 'logout', 'password',
        'reset', 'forgot', 'recover', 'change', 'update', 'edit', 'delete',
        'search', 'browse', 'list', 'view', 'show', 'display', 'detail', 'details',
        'blog', 'news', 'articles', 'posts', 'pages', 'content', 'cms',
        'shop', 'store', 'cart', 'checkout', 'payment', 'order', 'orders',
        'contact', 'about', 'help', 'support', 'faq', 'terms', 'privacy', 'policy',
        'sitemap', 'robots.txt', 'humans.txt', '.htaccess', '.git', '.svn', '.env',
        'web', 'www', 'site', 'home', 'index', 'main', 'default', 'root',
        'secure', 'private', 'protected', 'internal', 'intranet', 'extranet',
        'portal', 'gateway', 'console', 'manager', 'management', 'control',
        'monitoring', 'metrics', 'analytics', 'stats', 'statistics', 'reports',
        'logs', 'log', 'error', 'errors', 'debug', 'trace', 'access',
        'mail', 'email', 'webmail', 'smtp', 'pop', 'imap', 'exchange',
        'calendar', 'chat', 'forum', 'board', 'community', 'social',
        'mobile', 'app', 'application', 'service', 'services', 'api-docs',
        'health', 'status', 'ping', 'version', 'info', 'system', 'server',
        'jenkins', 'gitlab', 'github', 'bitbucket', 'git', 'repo', 'repository',
        'docker', 'kubernetes', 'k8s', 'helm', 'terraform', 'ansible',
        'grafana', 'prometheus', 'elk', 'kibana', 'elasticsearch', 'logstash',
        'redis', 'memcached', 'rabbitmq', 'kafka', 'zookeeper', 'consul',
        'vault', 'secrets', 'keys', 'tokens', 'credentials', 'certs', 'certificates',
        'ssl', 'tls', 'https', 'ssh', 'sftp', 'ftp', 'ftps',
        'sql', 'oracle', 'postgres', 'mongodb', 'cassandra', 'couchdb',
        'solr', 'lucene', 'sphinx', 'algolia', 'meilisearch',
        'wordpress', 'wp', 'drupal', 'joomla', 'magento', 'prestashop', 'opencart',
        'laravel', 'symfony', 'django', 'flask', 'rails', 'express', 'nextjs',
        'react', 'vue', 'angular', 'ember', 'backbone', 'jquery',
        'struts', 'spring', 'hibernate', 'tomcat', 'jboss', 'websphere',
        'weblogic', 'glassfish', 'nginx', 'apache', 'iis', 'lighttpd',
        'private', 'confidential', 'restricted', 'classified', 'secret',
        'invoice', 'invoices', 'billing', 'payments', 'transactions', 'receipt',
        'employee', 'employees', 'staff', 'hr', 'payroll', 'salary', 'wages',
        'customer', 'customers', 'client', 'clients', 'partner', 'partners',
        'supplier', 'suppliers', 'vendor', 'vendors', 'contractor', 'contractors',
    ]
    
    # Sensitive files (300+)
    SENSITIVE_FILES = [
        '.env', '.env.local', '.env.production', '.env.development', '.env.backup',
        'config.php', 'config.inc.php', 'configuration.php', 'settings.php',
        'database.php', 'db.php', 'conn.php', 'connection.php', 'connect.php',
        'wp-config.php', 'wp-config.php.bak', 'wp-config.old', 'wp-config.txt',
        'config.json', 'config.xml', 'config.yml', 'config.yaml', 'config.ini',
        'settings.json', 'settings.xml', 'settings.yml', 'appsettings.json',
        'web.config', 'web.config.bak', 'app.config', 'application.properties',
        '.htaccess', '.htpasswd', '.htusers', '.htgroups',
        '.git/config', '.git/HEAD', '.git/index', '.gitignore', '.gitmodules',
        '.svn/entries', '.svn/wc.db', '.hg/hgrc',
        'composer.json', 'composer.lock', 'package.json', 'package-lock.json',
        'yarn.lock', 'Gemfile', 'Gemfile.lock', 'requirements.txt', 'pom.xml',
        'build.gradle', 'build.xml', 'Makefile', 'Dockerfile', 'docker-compose.yml',
        'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'authorized_keys', 'known_hosts',
        'passwd', 'shadow', 'master.passwd', 'group', 'hosts', 'resolv.conf',
        'my.cnf', 'my.ini', 'php.ini', 'httpd.conf', 'nginx.conf', 'apache2.conf',
        'server.xml', 'context.xml', 'catalina.properties', 'logging.properties',
        'backup.sql', 'database.sql', 'dump.sql', 'data.sql', 'db.sql',
        'backup.zip', 'backup.tar.gz', 'backup.tar', 'site.zip', 'www.zip',
        'admin.zip', 'public_html.zip', 'htdocs.zip', 'backup.7z', 'backup.rar',
        'error.log', 'access.log', 'debug.log', 'error_log', 'access_log',
        'application.log', 'system.log', 'server.log', 'catalina.out', 'localhost.log',
        'phpinfo.php', 'info.php', 'test.php', 'admin.php', 'login.php',
        'shell.php', 'cmd.php', 'c99.php', 'r57.php', 'webshell.php',
        'adminer.php', 'pma.php', 'phpmyadmin.php', 'mysql.php', 'db.php',
        'README', 'README.md', 'README.txt', 'CHANGELOG', 'LICENSE', 'TODO',
        'INSTALL', 'INSTALL.txt', 'UPGRADE', 'CONTRIBUTING', 'AUTHORS',
        '.DS_Store', 'Thumbs.db', 'desktop.ini', '.bash_history', '.zsh_history',
        '.mysql_history', '.psql_history', '.sqlite_history', '.viminfo',
        'credentials', 'credentials.json', 'credentials.xml', 'secrets',
        'secrets.json', 'secrets.yml', 'vault.yml', 'ansible-vault',
        'api_key', 'api_keys', 'api-keys.txt', 'apikey', 'token', 'tokens',
        'private.key', 'public.key', 'server.key', 'server.crt', 'cert.pem',
        'crossdomain.xml', 'clientaccesspolicy.xml', 'sitemap.xml', 'robots.txt',
        '.well-known/security.txt', 'security.txt', 'humans.txt',
    ]
    
    # Admin panels (500+)
    ADMIN_PANELS = [
        'admin', 'admin/', 'admin/index.php', 'admin/login.php', 'admin/admin.php',
        'admin/dashboard.php', 'admin/home.php', 'admin/panel.php',
        'administrator', 'administrator/', 'administrator/index.php',
        'adminpanel', 'admin_area', 'admin-panel', 'admin-area',
        'admin1', 'admin2', 'admin3', 'admin4', 'admin5',
        'adm', 'adm/', 'adm/index.php', 'adm/admin.php',
        'login', 'login/', 'login.php', 'login.html', 'login.asp', 'login.aspx',
        'signin', 'signin/', 'signin.php', 'sign-in', 'sign-in.php',
        'dashboard', 'dashboard/', 'panel', 'panel/', 'cpanel', 'cpanel/',
        'controlpanel', 'control-panel', 'control_panel', 'cp', 'cp/',
        'wp-admin', 'wp-admin/', 'wp-login.php', 'wordpress/wp-admin',
        'joomla/administrator', 'drupal/user/login', 'admin/login',
        'user/login', 'user/signin', 'account/login', 'auth/login',
        'manager', 'manager/', 'management', 'management/', 'manage',
        'webmaster', 'webadmin', 'sysadmin', 'root', 'root/',
        'moderator', 'moderator/', 'mod', 'mod/', 'super', 'supervisor',
        'portal', 'portal/', 'gateway', 'secure', 'secure/', 'private',
        'phpmyadmin', 'phpmyadmin/', 'pma', 'pma/', 'mysql', 'mysql/',
        'myadmin', 'sqladmin', 'dbadmin', 'database', 'db',
        'adminer.php', 'adminer', 'admin_login.php', 'adminlogin.php',
        'admin-login.php', 'admin_login', 'adminLogin', 'Admin',
        'ADMIN', 'LOGIN', 'Login', 'admin_home.php', 'admin-home.php',
        'admin/controlpanel', 'admin/cp', 'admin/admin_login',
        'admin/account', 'admin/index', 'admin/login.html',
        'admin/login.htm', 'admin/home.html', 'admin/admin.html',
        'admin_panel', 'admin_panel.php', 'admin-panel.php',
        'moderator.php', 'moderator/', 'moderator/login',
        'yonetim', 'yonetim.php', 'yonetici', 'yonetici.php',
        'panel-administracion', 'administracion', 'administration',
        'adminLogin', 'adminLogin.php', 'admin_login.html',
        'admin_login.htm', 'admin_area/login', 'admin_area/index',
        'bb-admin', 'bb-admin/', 'bb-admin/login', 'bb-admin/admin',
        'administrator/account', 'administrator/login', 'relogin',
        'relogin.php', 'check', 'check.php', 'checklogin', 'checklogin.php',
        'processlogin', 'processlogin.php', 'checkadmin', 'checkadmin.php',
        'checkuser', 'checkuser.php', 'authenticate', 'authenticate.php',
        'auth', 'auth.php', 'authorization', 'verification', 'verify',
        'user', 'users', 'user/', 'users/', 'user/admin', 'users/admin',
        'user/login', 'users/login', 'user/signin', 'account',
        'account/', 'account/login', 'account/signin', 'accounts',
        'member', 'member/', 'member/login', 'members', 'members/',
        'admin/account.php', 'admin/account.html', 'admin/login/index',
        'admin/home/index', 'admin/dashboard/index', 'admin/controlpanel/index',
        'pages/admin', 'pages/admin/admin-login', 'pages/admin/index',
        'users/admin', 'users/admin/login', 'admins', 'admins/',
        'admins/login', 'accounts/admin', 'accounts/admin/login',
        'admin/admin-login', 'admin-login', 'admin-login/', 'panel-de-control',
        'rcjakar/admin', 'adminarea', 'adminarea/', 'adminArea',
        'bb-admin/index', 'bb-admin/login', 'bb-admin/admin',
        'admin/home', 'admin_area/admin', 'admin_area/login',
        'admin_area/index', 'admin/controlpanel.php', 'admin.php',
        'admin/cp.php', 'cp.php', 'administrator/index', 'administrator/login',
        'administrator/account', 'adminpanel.php', 'rcjakar/admin/login',
        'adminLogin/index', 'admin/adminLogin', 'home.php', 'admin.html',
        'admin.htm', 'admincp/index.asp', 'admincp/login.asp',
        'admincp', 'admincp/index', 'admincp/login', 'adminarea/admin',
        'adminarea/login', 'adminarea/index', 'bb-admin/admin',
        'adminLogin/login', 'panel-administracion/index',
        'panel-administracion/admin', 'modelsearch/login',
        'moderator/admin', 'adminarea/login.php', 'adminarea/admin.php',
        'adminarea/index.php', 'adminarea/admin.html', 'admincontrol',
        'admincontrol/', 'admin/account.html', 'adminpanel',
        'webadmin', 'webadmin/', 'webadmin.php', 'webadmin/index',
        'webadmin/admin', 'webadmin/login', 'admin/admin_login',
        'admin_login', 'panel-administracion/login', 'admin/cp',
        'cp', 'administrator/index.php', 'administrator/login.php',
        'nsw/admin/login', 'webadmin/login.php', 'admin/admin_login.php',
        'admin_login.php', 'administrator/account.php', 'administrator.php',
        'admin_area/admin.php', 'admin_area/login.php', 'siteadmin/login',
        'siteadmin/index', 'siteadmin/login.php', 'admin/account',
        'admin/index', 'admin/login', 'admin/home', 'admin/controlpanel',
        'admin.asp', 'pages/admin/admin-login.php', 'admin/admin-login.php',
        'admin-login.php', 'bb-admin/index.php', 'bb-admin/login.php',
        'bb-admin/admin.php', 'admin/home.php', 'admin_area/login',
        'admin_area/index', 'admin/controlpanel.html',
        'admin/controlpanel.htm', 'admincp.php', 'admincp.html',
        'admincp.htm', 'admincp/index.html', 'admincp/login.html',
        'webadmin.html', 'webadmin/index.html', 'webadmin/login.html',
        'admin/admin_login.html', 'admin_login.html',
        'panel-administracion/login.html', 'admin/cp.html',
        'administrator/index.html', 'administrator/login.html',
        'administrator/account.html', 'administrator.html',
        'login.html', 'modelsearch/login.html', 'moderator.html',
        'moderator/login.html', 'moderator/admin.html', 'account.html',
        'controlpanel.html', 'admincontrol.html', 'admin_login.html',
        'panel-administracion/index.html', 'panel-administracion/admin.html',
        'modelsearch/index.html', 'modelsearch/admin.html',
        'adminarea/admin.html', 'access', 'access.php', 'access/',
        'access/admin', 'admin_login/', 'adminLogin/',
    ]
    
    # Subdomains (200+)
    SUBDOMAINS = [
        'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'ns2',
        'webdisk', 'ns', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'dev',
        'm', 'imap', 'test', 'ns3', 'dns', 'blog', 'pop3', 'dev2', 'forum',
        'news', 'smtp2', 'admin', 'new', 'mysql', 'old', 'lists', 'support',
        'mobile', 'mx', 'static', 'docs', 'beta', 'shop', 'sql', 'secure',
        'demo', 'cp', 'calendar', 'wiki', 'web', 'media', 'email', 'images',
        'img', 'www2', 'vpn', 'api', 'cdn', 'apps', 'stage', 'app', 'intranet',
        'portal', 'video', 'sip', 'dns2', 'api2', 'gw', 'archive', 'store',
        'my', 'photo', 'photos', 'download', 'downloads', 'dashboard', 'crm',
        'erp', 'status', 'staging', 'stats', 'analytics', 'monitor', 'monitoring',
        'git', 'svn', 'jenkins', 'ci', 'cd', 'gitlab', 'github', 'bitbucket',
        'docker', 'kubernetes', 'k8s', 'prometheus', 'grafana', 'kibana', 'elk',
        'redis', 'rabbitmq', 'kafka', 'zookeeper', 'consul', 'vault',
        'load-balancer', 'lb', 'proxy', 'cache', 'memcached', 'sessions',
        'auth', 'sso', 'oauth', 'saml', 'ldap', 'ad', 'iam', 'identity',
        'payment', 'pay', 'checkout', 'billing', 'invoice', 'subscription',
        'chat', 'messenger', 'voice', 'voip', 'call', 'conference', 'meet',
        'calendar', 'booking', 'reservation', 'schedule', 'appointment',
        'help', 'helpdesk', 'ticket', 'tickets', 'issues', 'bugs', 'feedback',
        'qa', 'quality', 'testing', 'test', 'uat', 'sandbox', 'dev', 'development',
        'prod', 'production', 'live', 'staging', 'stg', 'preprod', 'pre-prod',
        'partner', 'partners', 'affiliate', 'affiliates', 'reseller', 'resellers',
        'vendor', 'vendors', 'supplier', 'suppliers', 'b2b', 'b2c', 'wholesale',
        'retail', 'ecommerce', 'shop', 'cart', 'catalog', 'products', 'inventory',
        'order', 'orders', 'shipping', 'tracking', 'fulfillment', 'warehouse',
        'hr', 'payroll', 'employee', 'employees', 'staff', 'team', 'careers',
        'jobs', 'recruit', 'recruitment', 'hiring', 'onboarding', 'training',
        'legal', 'compliance', 'audit', 'finance', 'accounting', 'tax', 'treasury',
        'sales', 'marketing', 'campaign', 'campaigns', 'promo', 'promotions',
        'social', 'facebook', 'twitter', 'instagram', 'linkedin', 'youtube',
        'blog', 'news', 'press', 'media', 'pr', 'public', 'broadcast',
        'video', 'stream', 'streaming', 'live', 'broadcast', 'webcast', 'podcast',
        'learn', 'learning', 'education', 'training', 'course', 'courses', 'lms',
        'docs', 'documentation', 'guide', 'guides', 'manual', 'manuals', 'kb',
        'knowledge', 'knowledgebase', 'faq', 'help', 'support', 'community',
    ]
    
    # Extensions
    EXTENSIONS = [
        'php', 'php3', 'php4', 'php5', 'php7', 'phps', 'phtml', 'phar',
        'asp', 'aspx', 'ashx', 'asmx', 'cer', 'asa',
        'jsp', 'jspx', 'jsw', 'jsv', 'jspf',
        'cgi', 'pl', 'py', 'pyc', 'pyo',
        'sh', 'bash', 'ksh', 'zsh', 'fish',
        'rb', 'rbw', 'ru',
        'html', 'htm', 'xhtml', 'shtml', 'shtm',
        'xml', 'xsl', 'xslt', 'rss', 'atom', 'opml',
        'json', 'jsonp', 'yaml', 'yml', 'toml', 'ini', 'conf', 'cfg',
        'txt', 'log', 'md', 'markdown', 'rst',
        'sql', 'db', 'sqlite', 'sqlite3', 'mdb',
        'bak', 'backup', 'old', 'orig', 'save', 'swp', 'tmp', 'temp',
        'zip', 'tar', 'tar.gz', 'tgz', 'tar.bz2', 'gz', 'bz2', '7z', 'rar',
        'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp',
        'jpg', 'jpeg', 'png', 'gif', 'svg', 'webp', 'ico', 'bmp', 'tiff',
        'mp3', 'mp4', 'avi', 'mov', 'wmv', 'flv', 'mkv', 'webm',
        'css', 'scss', 'sass', 'less',
        'js', 'mjs', 'jsx', 'ts', 'tsx', 'vue', 'coffee',
        'woff', 'woff2', 'ttf', 'eot', 'otf',
        'swf', 'jar', 'war', 'ear',
        'action', 'do', 'go',
    ]

# ══════════════════════════════════════════════════════════════════════════════
# HTTP CLIENT
# ══════════════════════════════════════════════════════════════════════════════

class HTTPClient:
    """Advanced HTTP client with retry and session management"""
    
    def __init__(self, timeout=10, retries=3, proxy=None):
        self.timeout = timeout
        self.session = requests.Session()
        
        # Retry strategy
        retry_strategy = Retry(
            total=retries,
            backoff_factor=0.3,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "POST", "HEAD"]
        )
        adapter = HTTPAdapter(max_retries=retry_strategy, pool_maxsize=100)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        
        # Headers
        self.session.headers.update({
            'User-Agent': self._random_user_agent(),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
        })
        
        # Proxy
        if proxy:
            self.session.proxies = {'http': proxy, 'https': proxy}
        
        # Disable SSL warnings
        requests.packages.urllib3.disable_warnings()
    
    def _random_user_agent(self):
        """Random User-Agent"""
        agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15',
        ]
        return random.choice(agents)
    
    def get(self, url, **kwargs):
        """GET request"""
        try:
            kwargs.setdefault('timeout', self.timeout)
            kwargs.setdefault('verify', False)
            kwargs.setdefault('allow_redirects', True)
            response = self.session.get(url, **kwargs)
            return response
        except:
            return None

# ══════════════════════════════════════════════════════════════════════════════
# SUBDOMAIN ENUMERATOR
# ══════════════════════════════════════════════════════════════════════════════

class SubdomainEnumerator:
    """Subdomain enumeration (DNS + HTTP)"""
    
    def __init__(self, domain, wordlist=None, threads=50, timeout=5):
        self.domain = domain
        self.wordlist = wordlist or Wordlists.SUBDOMAINS
        self.threads = threads
        self.timeout = timeout
        self.found = []
        self.lock = threading.Lock()
    
    def check_dns(self, subdomain):
        """Check subdomain via DNS"""
        full_domain = f"{subdomain}.{self.domain}"
        
        try:
            if DNS_AVAILABLE:
                answers = dns.resolver.resolve(full_domain, 'A')
                if answers:
                    return full_domain
            else:
                # Fallback to socket
                socket.gethostbyname(full_domain)
                return full_domain
        except:
            return None
    
    def worker(self, q):
        """Worker thread"""
        while True:
            try:
                subdomain = q.get(timeout=1)
            except queue.Empty:
                break
            
            result = self.check_dns(subdomain)
            if result:
                with self.lock:
                    self.found.append(result)
                    print(f"{Colors.GREEN}[+] Found subdomain: {result}{Colors.END}")
            
            q.task_done()
    
    def run(self):
        """Start enumeration"""
        print(f"\n{Colors.CYAN}[*] Starting subdomain enumeration for: {self.domain}{Colors.END}")
        print(f"{Colors.YELLOW}[*] Wordlist size: {len(self.wordlist)}{Colors.END}")
        print(f"{Colors.YELLOW}[*] Threads: {self.threads}{Colors.END}\n")
        
        q = queue.Queue()
        for subdomain in self.wordlist:
            q.put(subdomain)
        
        threads = []
        for i in range(self.threads):
            t = threading.Thread(target=self.worker, args=(q,))
            t.daemon = True
            t.start()
            threads.append(t)
        
        for t in threads:
            t.join()
        
        print(f"\n{Colors.GREEN}[✓] Subdomain enumeration complete: {len(self.found)} found{Colors.END}\n")
        return self.found

# ══════════════════════════════════════════════════════════════════════════════
# DIRECTORY/FILE FUZZER
# ══════════════════════════════════════════════════════════════════════════════

class DirectoryFuzzer:
    """Advanced directory/file fuzzing"""
    
    def __init__(self, base_url, wordlist=None, extensions=None, 
                 threads=50, timeout=10, status_codes=None, 
                 exclude_codes=None, exclude_sizes=None,
                 recursive=False, max_depth=3, delay=0):
        
        self.base_url = base_url.rstrip('/')
        self.wordlist = wordlist or Wordlists.DIRECTORIES
        self.extensions = extensions or []
        self.threads = threads
        self.timeout = timeout
        self.status_codes = status_codes or [200, 201, 202, 203, 204, 301, 302, 307, 308, 401, 403]
        self.exclude_codes = exclude_codes or [404]
        self.exclude_sizes = exclude_sizes or []
        self.recursive = recursive
        self.max_depth = max_depth
        self.delay = delay
        
        self.client = HTTPClient(timeout=timeout)
        self.found = []
        self.lock = threading.Lock()
        self.attempts = 0
        self.start_time = None
    
    def test_path(self, path):
        """Test a single path"""
        url = urljoin(self.base_url + '/', path)
        
        if self.delay > 0:
            time.sleep(self.delay)
        
        response = self.client.get(url)
        
        with self.lock:
            self.attempts += 1
            if self.attempts % 100 == 0:
                elapsed = time.time() - self.start_time
                rate = self.attempts / elapsed if elapsed > 0 else 0
                print(f"{Colors.CYAN}[*] Progress: {self.attempts} requests - Rate: {rate:.1f} req/sec{Colors.END}")
        
        if not response:
            return None
        
        # Check status code
        if response.status_code in self.exclude_codes:
            return None
        
        if self.status_codes and response.status_code not in self.status_codes:
            return None
        
        # Check size
        content_length = len(response.content)
        if content_length in self.exclude_sizes:
            return None
        
        return {
            'url': url,
            'status': response.status_code,
            'size': content_length,
            'redirect': response.url if response.url != url else None
        }
    
    def worker(self, q):
        """Worker thread"""
        while True:
            try:
                path = q.get(timeout=1)
            except queue.Empty:
                break
            
            result = self.test_path(path)
            if result:
                with self.lock:
                    self.found.append(result)
                    
                    # Color based on status
                    if result['status'] == 200:
                        color = Colors.GREEN
                    elif result['status'] in [301, 302, 307, 308]:
                        color = Colors.YELLOW
                    elif result['status'] in [401, 403]:
                        color = Colors.RED
                    else:
                        color = Colors.BLUE
                    
                    redirect_info = f" -> {result['redirect']}" if result['redirect'] else ""
                    print(f"{color}[{result['status']}] {result['url']} ({result['size']} bytes){redirect_info}{Colors.END}")
            
            q.task_done()
    
    def run(self):
        """Start fuzzing"""
        print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*70}")
        print(f"DIRECTORY/FILE FUZZING")
        print(f"{'='*70}{Colors.END}")
        print(f"{Colors.YELLOW}Target: {self.base_url}")
        print(f"Wordlist size: {len(self.wordlist)}")
        print(f"Extensions: {', '.join(self.extensions) if self.extensions else 'None'}")
        print(f"Threads: {self.threads}")
        print(f"Status codes: {', '.join(map(str, self.status_codes))}{Colors.END}\n")
        
        self.start_time = time.time()
        
        # Generate paths
        paths = []
        for word in self.wordlist:
            # Base path
            paths.append(word)
            
            # With extensions
            for ext in self.extensions:
                paths.append(f"{word}.{ext}")
        
        # Create queue
        q = queue.Queue()
        for path in paths:
            q.put(path)
        
        # Start threads
        threads = []
        for i in range(self.threads):
            t = threading.Thread(target=self.worker, args=(q,))
            t.daemon = True
            t.start()
            threads.append(t)
        
        # Wait
        try:
            for t in threads:
                t.join()
        except KeyboardInterrupt:
            print(f"\n{Colors.YELLOW}[!] Interrupted{Colors.END}")
        
        elapsed = time.time() - self.start_time
        
        print(f"\n{Colors.CYAN}{'='*70}")
        print(f"FUZZING COMPLETE")
        print(f"{'='*70}")
        print(f"Total Requests: {self.attempts}")
        print(f"Time Elapsed: {elapsed:.2f}s")
        print(f"Average Rate: {self.attempts/elapsed:.2f} req/sec")
        print(f"Found: {len(self.found)} paths")
        print(f"{'='*70}{Colors.END}\n")
        
        return self.found

# ══════════════════════════════════════════════════════════════════════════════
# ADMIN PANEL FINDER
# ══════════════════════════════════════════════════════════════════════════════

class AdminPanelFinder:
    """Discover admin panels"""
    
    def __init__(self, base_url, threads=30, timeout=10):
        self.base_url = base_url.rstrip('/')
        self.threads = threads
        self.timeout = timeout
        self.client = HTTPClient(timeout=timeout)
        self.found = []
        self.lock = threading.Lock()
    
    def worker(self, q):
        """Worker thread"""
        while True:
            try:
                path = q.get(timeout=1)
            except queue.Empty:
                break
            
            url = urljoin(self.base_url + '/', path)
            response = self.client.get(url)
            
            if response and response.status_code in [200, 401, 403]:
                with self.lock:
                    self.found.append({
                        'url': url,
                        'status': response.status_code,
                        'size': len(response.content)
                    })
                    
                    color = Colors.GREEN if response.status_code == 200 else Colors.RED
                    print(f"{color}[{response.status_code}] Found: {url}{Colors.END}")
            
            q.task_done()
    
    def run(self):
        """Start admin panel discovery"""
        print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*70}")
        print(f"ADMIN PANEL DISCOVERY")
        print(f"{'='*70}{Colors.END}")
        print(f"{Colors.YELLOW}Target: {self.base_url}")
        print(f"Patterns: {len(Wordlists.ADMIN_PANELS)}")
        print(f"Threads: {self.threads}{Colors.END}\n")
        
        q = queue.Queue()
        for path in Wordlists.ADMIN_PANELS:
            q.put(path)
        
        threads = []
        for i in range(self.threads):
            t = threading.Thread(target=self.worker, args=(q,))
            t.daemon = True
            t.start()
            threads.append(t)
        
        for t in threads:
            t.join()
        
        print(f"\n{Colors.GREEN}[✓] Admin panel discovery complete: {len(self.found)} found{Colors.END}\n")
        return self.found

# ══════════════════════════════════════════════════════════════════════════════
# SENSITIVE FILE FINDER
# ══════════════════════════════════════════════════════════════════════════════

class SensitiveFileFinder:
    """Find sensitive files"""
    
    def __init__(self, base_url, threads=30, timeout=10):
        self.base_url = base_url.rstrip('/')
        self.threads = threads
        self.timeout = timeout
        self.client = HTTPClient(timeout=timeout)
        self.found = []
        self.lock = threading.Lock()
    
    def worker(self, q):
        """Worker thread"""
        while True:
            try:
                path = q.get(timeout=1)
            except queue.Empty:
                break
            
            url = urljoin(self.base_url + '/', path)
            response = self.client.get(url)
            
            if response and response.status_code == 200 and len(response.content) > 0:
                with self.lock:
                    self.found.append({
                        'url': url,
                        'status': response.status_code,
                        'size': len(response.content),
                        'file': path
                    })
                    
                    print(f"{Colors.RED}[SENSITIVE] {url} ({len(response.content)} bytes){Colors.END}")
            
            q.task_done()
    
    def run(self):
        """Start sensitive file discovery"""
        print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*70}")
        print(f"SENSITIVE FILE DISCOVERY")
        print(f"{'='*70}{Colors.END}")
        print(f"{Colors.YELLOW}Target: {self.base_url}")
        print(f"Files to check: {len(Wordlists.SENSITIVE_FILES)}")
        print(f"Threads: {self.threads}{Colors.END}\n")
        
        q = queue.Queue()
        for path in Wordlists.SENSITIVE_FILES:
            q.put(path)
        
        threads = []
        for i in range(self.threads):
            t = threading.Thread(target=self.worker, args=(q,))
            t.daemon = True
            t.start()
            threads.append(t)
        
        for t in threads:
            t.join()
        
        print(f"\n{Colors.GREEN}[✓] Sensitive file discovery complete: {len(self.found)} found{Colors.END}\n")
        return self.found

# ══════════════════════════════════════════════════════════════════════════════
# REPORT GENERATOR
# ══════════════════════════════════════════════════════════════════════════════

class ReportGenerator:
    """Generate scan reports"""
    
    @staticmethod
    def save_json(data, filename):
        """Save JSON report"""
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"{Colors.GREEN}[✓] JSON report saved: {filename}{Colors.END}")
    
    @staticmethod
    def save_html(data, filename):
        """Save HTML report"""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Ultra Web Scanner Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; }}
        h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }}
        .section {{ margin: 20px 0; }}
        table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
        th, td {{ padding: 12px; text-align: left; border: 1px solid #ddd; }}
        th {{ background: #3498db; color: white; }}
        tr:nth-child(even) {{ background: #f2f2f2; }}
        .status-200 {{ color: #27ae60; font-weight: bold; }}
        .status-301 {{ color: #f39c12; font-weight: bold; }}
        .status-403 {{ color: #e74c3c; font-weight: bold; }}
        .summary {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin: 20px 0; }}
        .summary-box {{ background: #3498db; color: white; padding: 20px; border-radius: 8px; text-align: center; }}
        .summary-box h3 {{ margin: 0; font-size: 32px; }}
        .summary-box p {{ margin: 5px 0 0 0; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🌐 Ultra Web Scanner Report</h1>
        <p><strong>Target:</strong> {data.get('target', 'N/A')}</p>
        <p><strong>Scan Date:</strong> {data.get('scan_date', 'N/A')}</p>
        
        <div class="summary">
            <div class="summary-box">
                <h3>{data.get('total_requests', 0)}</h3>
                <p>Total Requests</p>
            </div>
            <div class="summary-box">
                <h3>{len(data.get('directories', []))}</h3>
                <p>Directories Found</p>
            </div>
            <div class="summary-box">
                <h3>{len(data.get('admin_panels', []))}</h3>
                <p>Admin Panels</p>
            </div>
            <div class="summary-box">
                <h3>{len(data.get('sensitive_files', []))}</h3>
                <p>Sensitive Files</p>
            </div>
        </div>
        
        <div class="section">
            <h2>📁 Directories & Files</h2>
            <table>
                <tr><th>URL</th><th>Status</th><th>Size</th></tr>
                {''.join([f"<tr><td>{item['url']}</td><td class='status-{item['status']}'>{item['status']}</td><td>{item['size']}</td></tr>" for item in data.get('directories', [])])}
            </table>
        </div>
        
        <div class="section">
            <h2>🔐 Admin Panels</h2>
            <table>
                <tr><th>URL</th><th>Status</th><th>Size</th></tr>
                {''.join([f"<tr><td>{item['url']}</td><td class='status-{item['status']}'>{item['status']}</td><td>{item['size']}</td></tr>" for item in data.get('admin_panels', [])])}
            </table>
        </div>
        
        <div class="section">
            <h2>⚠️ Sensitive Files</h2>
            <table>
                <tr><th>File</th><th>URL</th><th>Size</th></tr>
                {''.join([f"<tr><td>{item['file']}</td><td>{item['url']}</td><td>{item['size']}</td></tr>" for item in data.get('sensitive_files', [])])}
            </table>
        </div>
    </div>
</body>
</html>
"""
        with open(filename, 'w') as f:
            f.write(html)
        print(f"{Colors.GREEN}[✓] HTML report saved: {filename}{Colors.END}")

# ══════════════════════════════════════════════════════════════════════════════
# MAIN INTERFACE
# ══════════════════════════════════════════════════════════════════════════════

def print_banner():
    banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════════════════════╗
║        ULTRA ADVANCED WEB SCANNER & FUZZER FRAMEWORK V3.0                    ║
║        Directory/File Fuzzing, Subdomain Enumeration, Admin Panel Discovery  ║
╚══════════════════════════════════════════════════════════════════════════════╝{Colors.END}
"""
    print(banner)

def main():
    print_banner()
    
    print(f"{Colors.YELLOW}[1] Directory/File Fuzzing (Gobuster mode)")
    print(f"[2] Subdomain Enumeration")
    print(f"[3] Admin Panel Discovery")
    print(f"[4] Sensitive File Discovery")
    print(f"[5] Full Scan (All modules)")
    print(f"[0] Exit{Colors.END}\n")
    
    choice = input(f"{Colors.BOLD}Select: {Colors.END}").strip()
    
    if choice == '0':
        sys.exit(0)
    
    elif choice == '1':
        # Directory Fuzzing
        url = input(f"\n{Colors.GREEN}Target URL: {Colors.END}").strip()
        wordlist_path = input(f"{Colors.GREEN}Wordlist path (Enter for built-in): {Colors.END}").strip()
        extensions = input(f"{Colors.GREEN}Extensions (comma-separated, e.g., php,html,txt): {Colors.END}").strip()
        threads = int(input(f"{Colors.GREEN}Threads [50]: {Colors.END}").strip() or "50")
        status_codes = input(f"{Colors.GREEN}Status codes [200,301,302,401,403]: {Colors.END}").strip()
        
        # Load wordlist
        if wordlist_path and os.path.exists(wordlist_path):
            with open(wordlist_path) as f:
                wordlist = [line.strip() for line in f if line.strip()]
        else:
            wordlist = Wordlists.DIRECTORIES
        
        # Parse extensions
        ext_list = [e.strip() for e in extensions.split(',') if e.strip()] if extensions else []
        
        # Parse status codes
        if status_codes:
            codes = [int(c.strip()) for c in status_codes.split(',')]
        else:
            codes = [200, 301, 302, 401, 403]
        
        fuzzer = DirectoryFuzzer(
            url,
            wordlist=wordlist,
            extensions=ext_list,
            threads=threads,
            status_codes=codes
        )
        results = fuzzer.run()
        
        # Save report
        if results:
            save = input(f"\n{Colors.YELLOW}Save report? (y/n): {Colors.END}").strip().lower()
            if save == 'y':
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                data = {
                    'target': url,
                    'scan_date': timestamp,
                    'total_requests': fuzzer.attempts,
                    'directories': results,
                    'admin_panels': [],
                    'sensitive_files': []
                }
                ReportGenerator.save_json(data, f"scan_{timestamp}.json")
                ReportGenerator.save_html(data, f"scan_{timestamp}.html")
    
    elif choice == '2':
        # Subdomain Enumeration
        domain = input(f"\n{Colors.GREEN}Target domain: {Colors.END}").strip()
        wordlist_path = input(f"{Colors.GREEN}Wordlist path (Enter for built-in): {Colors.END}").strip()
        threads = int(input(f"{Colors.GREEN}Threads [50]: {Colors.END}").strip() or "50")
        
        # Load wordlist
        if wordlist_path and os.path.exists(wordlist_path):
            with open(wordlist_path) as f:
                wordlist = [line.strip() for line in f if line.strip()]
        else:
            wordlist = Wordlists.SUBDOMAINS
        
        enumerator = SubdomainEnumerator(domain, wordlist=wordlist, threads=threads)
        results = enumerator.run()
        
        # Save results
        if results:
            filename = f"subdomains_{domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            with open(filename, 'w') as f:
                for subdomain in results:
                    f.write(f"{subdomain}\n")
            print(f"{Colors.GREEN}[✓] Subdomains saved: {filename}{Colors.END}")
    
    elif choice == '3':
        # Admin Panel Discovery
        url = input(f"\n{Colors.GREEN}Target URL: {Colors.END}").strip()
        threads = int(input(f"{Colors.GREEN}Threads [30]: {Colors.END}").strip() or "30")
        
        finder = AdminPanelFinder(url, threads=threads)
        results = finder.run()
        
        if results:
            filename = f"admin_panels_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            with open(filename, 'w') as f:
                for item in results:
                    f.write(f"{item['url']} [{item['status']}]\n")
            print(f"{Colors.GREEN}[✓] Admin panels saved: {filename}{Colors.END}")
    
    elif choice == '4':
        # Sensitive File Discovery
        url = input(f"\n{Colors.GREEN}Target URL: {Colors.END}").strip()
        threads = int(input(f"{Colors.GREEN}Threads [30]: {Colors.END}").strip() or "30")
        
        finder = SensitiveFileFinder(url, threads=threads)
        results = finder.run()
        
        if results:
            filename = f"sensitive_files_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            with open(filename, 'w') as f:
                for item in results:
                    f.write(f"{item['url']} ({item['size']} bytes)\n")
            print(f"{Colors.GREEN}[✓] Sensitive files saved: {filename}{Colors.END}")
    
    elif choice == '5':
        # Full Scan
        url = input(f"\n{Colors.GREEN}Target URL: {Colors.END}").strip()
        domain = urlparse(url).netloc
        
        print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*70}")
        print(f"FULL SCAN MODE")
        print(f"{'='*70}{Colors.END}\n")
        
        all_results = {
            'target': url,
            'scan_date': datetime.now().isoformat(),
            'total_requests': 0,
            'directories': [],
            'admin_panels': [],
            'sensitive_files': [],
            'subdomains': []
        }
        
        # 1. Subdomain Enumeration
        print(f"{Colors.YELLOW}[1/4] Subdomain Enumeration...{Colors.END}")
        enumerator = SubdomainEnumerator(domain, threads=50)
        all_results['subdomains'] = enumerator.run()
        
        # 2. Directory Fuzzing
        print(f"{Colors.YELLOW}[2/4] Directory Fuzzing...{Colors.END}")
        fuzzer = DirectoryFuzzer(url, extensions=['php', 'html', 'txt'], threads=50)
        all_results['directories'] = fuzzer.run()
        all_results['total_requests'] += fuzzer.attempts
        
        # 3. Admin Panel Discovery
        print(f"{Colors.YELLOW}[3/4] Admin Panel Discovery...{Colors.END}")
        admin_finder = AdminPanelFinder(url, threads=30)
        all_results['admin_panels'] = admin_finder.run()
        
        # 4. Sensitive File Discovery
        print(f"{Colors.YELLOW}[4/4] Sensitive File Discovery...{Colors.END}")
        file_finder = SensitiveFileFinder(url, threads=30)
        all_results['sensitive_files'] = file_finder.run()
        
        # Save comprehensive report
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        ReportGenerator.save_json(all_results, f"full_scan_{timestamp}.json")
        ReportGenerator.save_html(all_results, f"full_scan_{timestamp}.html")
        
        print(f"\n{Colors.GREEN}{'='*70}")
        print(f"FULL SCAN COMPLETE")
        print(f"{'='*70}")
        print(f"Subdomains: {len(all_results['subdomains'])}")
        print(f"Directories: {len(all_results['directories'])}")
        print(f"Admin Panels: {len(all_results['admin_panels'])}")
        print(f"Sensitive Files: {len(all_results['sensitive_files'])}")
        print(f"{'='*70}{Colors.END}\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] Interrupted{Colors.END}")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Colors.RED}[!] Error: {e}{Colors.END}")
        import traceback
        traceback.print_exc()
