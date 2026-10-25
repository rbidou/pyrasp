#
# VERSION
#

DATA_VERSION = '0.10.2'
XSS_MODEL_VERSION = '3.2.0'
SQLI_MODEL_VERSION = '3.3.0'
PROMPT_MODEL_VERSION = '1.1.0'

#
# PLATFORMS
#

CLOUD_FUNCTIONS = ['AWS Lambda', 'Google Cloud Function', 'Azure Function' ]

# 
# UTILS
#

PATTERN_CHECK_FUNCTIONS = [ 'regex', 'starts', 'contains', 'match', 'ends' ]

#
# DETECTION
#

ATTACKS = [
    'Blacklisted IP',       # 0
    'Invalid Path',         # 1
    'Flood',                # 2
    'Host Spoofing',        # 3
    'Decoyed',              # 4
    'Format Mismatch',      # 5
    'SQL Injection',        # 6
    'XSS',                  # 7
    'Parameter Pollution',  # 8
    'Command Injection',    # 9
    'Forbidden Header',     # 10
    'Data Leak Prevention', # 11
    'Brute Force',          # 12
    'Zero-Trust',           # 13
    'Prompt Injection',     # 14
    'Upload Validation',    # 15
    'Suspicious Characters',# 16
    'Bot Detection'         # 17
]

BRUTE_FORCE_ATTACKS = [ 1, 3, 5, 10 ]

# Attacks IDs
ATTACK_BLACKLIST = 0
ATTACK_PATH = 1
ATTACK_FLOOD = 2
ATTACK_SPOOF = 3
ATTACK_DECOY = 4
ATTACK_FORMAT = 5
ATTACK_SQLI = 6
ATTACK_XSS = 7
ATTACK_HPP = 8
ATTACK_CMD = 9
ATTACK_HEADER = 10
ATTACK_DLP = 11
ATTACK_BRUTE = 12
ATTACK_ZTAA = 13
ATTACK_PROMPT = 14
ATTACK_UPLOAD = 15
ATTACK_CHARS = 16
ATTACK_BOTS = 17

ATTACKS_CHECKS = [
    'blacklist',
    'path',
    'flood',
    'spoofing',
    'decoy',
    'format',
    'sqli',
    'xss',
    'hpp',
    'command',
    'headers',
    'dlp',
    'brute',
    'ztaa',
    'prompt',
    'upload',
    'chars',
    'bots'
]

ATTACKS_CODES = {
    ATTACK_BLACKLIST: ['PCB000'],
    ATTACK_PATH: ['T1592.002', 'PCB001'],
    ATTACK_FLOOD: ['T1498', 'PCB002'],
    ATTACK_SPOOF: ['T1594', 'PCB003'],
    ATTACK_DECOY: ['T1592.002', 'PCB004'],
    ATTACK_FORMAT: ['PCB005'],
    ATTACK_SQLI: ['T1111', 'PCB006'],
    ATTACK_XSS: ['T1059.007', 'PCB007'],
    ATTACK_HPP: ['T1211', 'PCB008' ],
    ATTACK_CMD: ['T1059', 'PCB009'],
    ATTACK_HEADER: ['PCB010'],
    ATTACK_DLP: ['T1052', 'PCB011'],
    ATTACK_BRUTE : ['T1110', 'PCB012'],
    ATTACK_ZTAA: [ 'PCB013' ],
    ATTACK_PROMPT: ['AML.T0051.000', 'PCB014' ],
    ATTACK_UPLOAD: [ 'PCB015' ],
    ATTACK_CHARS: [ 'T1027.018', 'PCB016'],
    ATTACK_BOTS: [ 'PCB017' ]
}
   

SQL_INJECTIONS_VECTORS = [ 'path', 'cookies', 'qs_variables', 'post_variables', 'qs_values', 'post_values', 'json_keys', 'json_values', 'headers_values', 'user_agent', 'referer', 'mcp_values' ]
XSS_VECTORS = [ 'path', 'cookies', 'qs_variables', 'post_variables', 'qs_values', 'post_values', 'json_keys', 'json_values', 'headers_values', 'user_agent', 'referer', 'mcp_values' ]
COMMAND_INJECTIONS_VECTORS = [ 'qs_variables', 'post_variables', 'qs_values', 'post_values', 'json_keys', 'json_values', 'mcp_values' ]
PROMPT_INJECTIONS_VECTORS = [ 'qs_values', 'post_values', 'json_values', 'mcp_values' ]
CHARS_VECTORS = [ 'path', 'cookies', 'qs_variables', 'post_variables', 'qs_values', 'post_values', 'json_keys', 'json_values', 'headers_values', 'user_agent', 'referer', 'mcp_values' ]

DLP_PATTERNS = {
    'phone': [ r'(011|00|\+)((?:9[679]|8[035789]|6[789]|5[90]|42|3[578]|2[1-689])|9[0-58]|8[1246]|6[0-6]|5[1-8]|4[013-9]|3[0-469]|2[70]|7|1)(?:\W*\d){0,13}\d' ],
    'cc': [ r'(?:4[0-9]{12}(?:[0-9]{3})?|(?:5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)[0-9]{12}|3[47][0-9]{13})' ],
    'key': [ r'-----BEGIN\s(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED)?\s?PRIVATE KEY(?:\sBLOCK)?-----' ],
    # MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512: any longer hex run contains a 32 characters one,
    # so a single bounded run detects the same values as the former 6 lengths alternation
    'hash': [ r'[a-f0-9]{32,128}' ],
    'windows': [
        r'(\$NT\$)?[a-f0-9]{32}$', # NTLM
        r'([^\\\/:*?\"<>|]{1,20}:)?[a-f0-9]{32}(:[^\\\/:*?\"<>|]{1,20})?', # Domain Cached
        r'([^\\\/:*?\"<>|]{1,20}:)?(\\$DCC2\\$10240#[^\\\/:*?\"<>|]{1,20}#)?[a-f0-9]{32}', # Domain Cached 2
        r'[^\\\/:*?\"<>|]{1,20}[:]{2,3}([^\\\/:*?\"<>|]{1,20})?:[a-f0-9]{48}:[a-f0-9]{48}:[a-f0-9]{16}', # NTLMv1
        r'([^\\\/:*?\"<>|]{1,20}\\)?[^\\\/:*?\"<>|]{1,20}[:]{2,3}([^\\\/:*?\"<>|]{1,20}:)?[^\\\/:*?\"<>|]{1,20}:[a-f0-9]{32}:[a-f0-9]+', # NTLMv2
        r'[a-f-0-9]{32}:[a-f-0-9]{32}', # SAM
    ],
    'linux': [
        r'\$(1|2(a|y)?|5|6)\$[a-z0-9\/.]{0,96}\$[a-z0-9\/.]{22,128}?' , # MD5 / Blowfish / SHA-256 / SHA-512
        r'\$(y|7)\$[.\/A-Za-z0-9]+\$[.\/A-Za-z0-9]{,86}\$[.\/A-Za-z0-9]{43}', # Yescrypt
    ],
    'api': [
        # aws-access-key-id  [high]
        r'\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b',
        # aws-secret-access-key  [medium]
        r"""(?i)aws[_\-\.]?(?:secret|sec)[_\-\.]?(?:access)?[_\-\.]?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})""",
        # azure-storage-connection-string  [high]
        r'DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]+;AccountKey=([A-Za-z0-9+/=]{86,88})',
        # azure-ad-client-secret  [medium]
        r"""(?i)client[_\-]?secret["']?\s*[:=]\s*["']?([A-Za-z0-9~._\-]{34,40})\b""",
        # gcp-api-key / google-gemini-key  [high]
        r'\b(AIza[0-9A-Za-z_\-]{35})\b',
        # gcp-oauth-client-id  [high]
        r'\b([0-9]+-[a-z0-9_]{32}\.apps\.googleusercontent\.com)\b',
        # gcp-service-account-json  [high]
        r'"type"\s*:\s*"service_account"[\s\S]{0,400}?"private_key"\s*:\s*"-----BEGIN',
        # github-token  [high]
        r'\b(gh[pousr]_[A-Za-z0-9]{36})\b',
        # github-fine-grained-pat  [high]
        r'\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b',
        # github-app-jwt-or-oauth-secret  [medium]
        r"""(?i)github[_\-]?(?:client[_\-]?)?secret["']?\s*[:=]\s*["']?([a-f0-9]{40})\b""",
        # gitlab-token  [high]
        r'\b(gl(?:pat|dt|rt|soat|ptt|oas)-[A-Za-z0-9_\-]{20,50})\b',
        # npm-token  [high]
        r'\b(npm_[A-Za-z0-9]{36})\b',
        # pypi-token  [high]
        r'\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})',
        # dockerhub-pat  [high]
        r'\b(dckr_pat_[A-Za-z0-9_\-]{27})\b',
        # openai-key  [high]
        r'\b(sk-(?:proj|svcacct|admin)?-?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b',
        # openai-key-legacy  [medium]
        r'\b(sk-[A-Za-z0-9]{48})\b',
        # anthropic-key  [high]
        r'\b(sk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_\-]{93}AA)\b',
        # huggingface-token  [high]
        r'\b(hf_[A-Za-z0-9]{34,})\b'
    ]
}

# DLP categories matched case-sensitively: their patterns set (?i) inline where needed
DLP_CASE_SENSITIVE = [ 'api' ]

# DLP categories skipped when the content holds no run of 32 hex characters, as all their patterns need one
DLP_HEX_GATED = [ 'hash', 'windows' ]
DLP_HEX_GATE = r'[0-9a-fA-F-]{32}'

# Lowercase literals of which at least one must appear in the lowercased content for a pattern
# to be able to match: the regular expression is skipped otherwise. Patterns not listed always run.
DLP_LITERALS = {
    r'-----BEGIN\s(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED)?\s?PRIVATE KEY(?:\sBLOCK)?-----': ( 'private key', ),
    r'\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b': ( 'a3t', 'akia', 'asia', 'abia', 'acca' ),
    r"""(?i)aws[_\-\.]?(?:secret|sec)[_\-\.]?(?:access)?[_\-\.]?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})""": ( 'aws', ),
    r'DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]+;AccountKey=([A-Za-z0-9+/=]{86,88})': ( 'accountkey=', ),
    r"""(?i)client[_\-]?secret["']?\s*[:=]\s*["']?([A-Za-z0-9~._\-]{34,40})\b""": ( 'client_secret', 'client-secret', 'clientsecret' ),
    r'\b(AIza[0-9A-Za-z_\-]{35})\b': ( 'aiza', ),
    r'\b([0-9]+-[a-z0-9_]{32}\.apps\.googleusercontent\.com)\b': ( '.apps.googleusercontent.com', ),
    r'"type"\s*:\s*"service_account"[\s\S]{0,400}?"private_key"\s*:\s*"-----BEGIN': ( 'service_account', ),
    r'\b(gh[pousr]_[A-Za-z0-9]{36})\b': ( 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_' ),
    r'\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b': ( 'github_pat_', ),
    r"""(?i)github[_\-]?(?:client[_\-]?)?secret["']?\s*[:=]\s*["']?([a-f0-9]{40})\b""": ( 'github', ),
    r'\b(gl(?:pat|dt|rt|soat|ptt|oas)-[A-Za-z0-9_\-]{20,50})\b': ( 'glpat-', 'gldt-', 'glrt-', 'glsoat-', 'glptt-', 'gloas-' ),
    r'\b(npm_[A-Za-z0-9]{36})\b': ( 'npm_', ),
    r'\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})': ( 'pypi-', ),
    r'\b(dckr_pat_[A-Za-z0-9_\-]{27})\b': ( 'dckr_pat_', ),
    r'\b(sk-(?:proj|svcacct|admin)?-?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b': ( 't3blbkfj', ),
    r'\b(sk-[A-Za-z0-9]{48})\b': ( 'sk-', ),
    r'\b(sk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_\-]{93}AA)\b': ( 'sk-ant-', ),
    r'\b(hf_[A-Za-z0-9]{34,})\b': ( 'hf_', ),
}

B64_PATTERN = r'^(?:[A-Za-z0-9+/]{4})+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$'

CHARS_PATTERNS = {
    'cyrillic': r'[\u0400-\u04FF]',
    'non_printable': r'[\x00-\x08\x0b\x0c\x0e-\x1f]',
    'invisible': r'[\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\uFFA0]' 
}

#
# DEFAULT CONFIGURATION
#

DEFAULT_SECURITY_CHECKS = {
    'path': 1,
    'headers': 0,
    'flood': 2,
    'spoofing': 0,
    'decoy': 2,
    'format': 2,
    'sqli': 2,
    'xss': 2,
    'hpp': 2,
    'command': 2,
    'method': 0,
    'dlp': 0,
    'brute': 2,
    'ztaa': 0,
    'prompt': 0,
    'upload': 0,
    'chars': 0,
    'bots': 0
}

DEFAULT_CONFIG = {
    'HOSTS' : [],
    'APP_NAME' : 'Web Server',

    'BLACKLIST_ACTION': 'block',
    'BLACKLIST_STATUS_CODE': 403,
    'BLACKLIST_ACTION_CONTENT': 'Blocked',

    'BLOCK_ACTION': 'block',
    'BLOCK_STATUS_CODE': 403,
    'BLOCK_ACTION_CONTENT': 'Blocked',

    'VERBOSE' : 0,
    'DECODE_B64' : True,

    'SECURITY_CHECKS' : DEFAULT_SECURITY_CHECKS,    

    'WHITELIST': [],
    'IGNORE_PATHS' : [ r'^/favicon.ico$',r'^/robots.txt$',r'^/sitemap\.(txt|xml)$'],

    'FORBIDDEN_HEADERS': [ ],
    'WHITELIST_HEADERS': [ ],

    'BRUTE_AND_FLOOD_PATHS' : [r'^/'],
    'FLOOD_DELAY' : 60,
    'FLOOD_RATIO' : 50,
    'ERROR_FLOOD_DELAY' : 10,
    'ERROR_FLOOD_RATIO' : 100,

    'BLACKLIST_DELAY' : 3600,
    'BLACKLIST_OVERRIDE' : False,
    'BLACKLIST_SHARE' : False,

    'DECOY_ROUTES' : [ 
        [ '/admin', 'ends' ],
        [ '/login', 'ends' ],
        [ '/logs', 'ends' ],
        [ '/version', 'ends' ],   
        [ '/cgi-bin/', 'starts' ],                      
        [ '/remote/', 'starts' ],                     
        [ '/.env', 'starts' ],                     
        [ '/owa/', 'starts' ],                        
        [ '/autodiscover', 'starts' ],
        [ '/Autodiscover', 'starts' ],
        [ '/.git/', 'starts' ],                
        [ '/.aws/', 'starts' ],
        [ '.php', 'ends' ]
    ],

    'EXCEPTIONS' : [],

    'XSS_PROBA' : 0.8,
    'SQLI_PROBA' : 0.7,

    'DLP_PHONE_NUMBERS': False,
    'DLP_CC_NUMBERS': False,
    'DLP_PRIVATE_KEYS': False,
    'DLP_HASHES': False,
    'DLP_WINDOWS_CREDS': False,
    'DLP_LINUX_CREDS': False,
    'DLP_API': False,
    'DLP_LOG_LEAKED_DATA': False,

    'UPLOAD_FILES': True,
    'UPLOAD_MAX_SIZE': 2,
    'UPLOAD_EXTENSIONS': [ 'jpg', 'png', 'gif', 'pdf' ],

    'LOG_ENABLED': False,
    'LOG_FORMAT': 'Syslog',
    'LOG_SERVER' : '127.0.0.1',    
    'LOG_PORT': 514,
    'LOG_PROTOCOL': 'UDP',
    'LOG_PATH': '',
    'LOG_FILE_SIZE': 50,
    'RESOLVE_COUNTRY': True,
    'LOG_JA4H_FINGERPRINT': False,

    'CHANGE_SERVER': True,
    'SERVER_HEADER': 'Apache',

    'BEACON': False,
    'TELEMETRY_DATA': False,
    'BEACON_URL': None,
    'BEACON_DELAY': 30,

    'ZTAA_HEADER': 'pcb-ztaa',
    'ZTAA_KEYS': [],
    'ZTAA_BROWSER_VERSION': False,

    'CHARS_CYRILLIC': False,
    'CHARS_INVISIBLE': False,
    'CHARS_NONPRINTABLE': False,

    # Machine learning checks: scores cache (per model, set at startup) and batches
    'ML_CACHE_SIZE': 10000,         # entries per model, 0 disables the cache
    'ML_CACHE_MAX_LENGTH': 1024,    # longer values are scored but not cached
    'ML_BATCH_SIZE': 256,           # XSS / SQLi values scored per model call
    'PROMPT_BATCH_SIZE': 32         # prompt injection values per model call
}

#
# TEMPLATES
#

CONFIG_TEMPLATES = {
    'default': {},
    'audit': {
        'SECURITY_CHECKS': {
            'path': 2,
            'headers': 0,
            'flood': 2,
            'spoofing': 2,
            'decoy': 2,
            'format': 2,
            'sqli': 2,
            'xss': 2,
            'hpp': 2,
            'command': 2,
            'method': 2,
            'dlp': 2,
            'brute': 2,
            'ztaa': 0,
            'prompt': 0,
            'upload': 2,
            'chars': 2,
            'bots': 2
        },
        'DECOY_ROUTES' : [ 
            [ '/admin', 'ends' ],
            [ '/login', 'ends' ],
            [ '/logs', 'ends' ],
            [ '/version', 'ends' ],   
            [ '/cgi-bin/', 'starts' ],                      
            [ '/remote/', 'starts' ],                     
            [ '/.env', 'starts' ],                     
            [ '/owa/', 'starts' ],                        
            [ '/autodiscover', 'starts' ],
            [ '/Autodiscover', 'starts' ],
            [ '/.git/', 'starts' ],                
            [ '/.aws/', 'starts' ],
            [ '.php', 'ends' ],
            [ 'wp-', 'contains' ]
        ],
        'DLP_PHONE_NUMBERS': True,
        'DLP_CC_NUMBERS': True,
        'DLP_PRIVATE_KEYS': True,
        'DLP_HASHES': True,
        'DLP_WINDOWS_CREDS': True,
        'DLP_LINUX_CREDS': True,
        'DLP_API': True,
        'DLP_LOG_LEAKED_DATA': True,
        'UPLOAD_FILES': False,
        'FLOOD_DELAY' : 60,
        'FLOOD_RATIO' : 10,
        'ERROR_FLOOD_DELAY' : 60,
        'ERROR_FLOOD_RATIO' : 10,
        'CHARS_CYRILLIC': True,
        'CHARS_INVISIBLE': True,
        'CHARS_NONPRINTABLE': True,
        'LOG_JA4H_FINGERPRINT': True,
        'VERBOSE': 100
    },
    'monitor': {
        'SECURITY_CHECKS': {
            'path': 3,
            'headers': 0,
            'flood': 0,
            'spoofing': 3,
            'decoy': 3,
            'format': 3,
            'sqli': 3,
            'xss': 3,
            'hpp': 3,
            'command': 3,
            'method': 3,
            'dlp': 3,
            'brute': 3,
            'ztaa': 0,
            'prompt': 0,
            'upload': 3,
            'chars': 3,
            'bots': 3
        },
        'DLP_PHONE_NUMBERS': True,
        'DLP_CC_NUMBERS': True,
        'DLP_PRIVATE_KEYS': True,
        'DLP_HASHES': True,
        'DLP_WINDOWS_CREDS': True,
        'DLP_LINUX_CREDS': True,
        'DLP_API': True,
        'DLP_LOG_LEAKED_DATA': True,
        'CHARS_CYRILLIC': True,
        'CHARS_INVISIBLE': True,
        'CHARS_NONPRINTABLE': False,
        'VERBOSE': 100
    },
    'llm': {
        'APP_NAME' : 'LLM Frontend',
        'SECURITY_CHECKS': {
            'path': 1,
            'headers': 0,
            'flood': 2,
            'spoofing': 0,
            'decoy': 2,
            'format': 2,
            'sqli': 2,
            'xss': 2,
            'hpp': 2,
            'command': 0,
            'method': 0,
            'dlp': 1,
            'brute': 2,
            'ztaa': 0,
            'prompt': 2,
            'upload': 1,
            'chars': 2,
            'bots': 1
        },
        'DLP_PHONE_NUMBERS': True,
        'DLP_CC_NUMBERS': True,
        'DLP_PRIVATE_KEYS': True,
        'DLP_HASHES': True,
        'DLP_WINDOWS_CREDS': True,
        'DLP_LINUX_CREDS': True,
        'DLP_API': True,
        'DLP_LOG_LEAKED_DATA': True,
        'CHARS_CYRILLIC': True,
        'CHARS_INVISIBLE': True
    },
    'mcp': {
        'APP_NAME' : 'MCP Server',
        'SECURITY_CHECKS': {
            'path': 1,
            'headers': 0,
            'flood': 2,
            'spoofing': 0,
            'decoy': 2,
            'format': 2,
            'sqli': 2,
            'xss': 2,
            'hpp': 2,
            'command': 2,
            'method': 0,
            'dlp': 2,
            'brute': 2,
            'ztaa': 0,
            'prompt': 0,
            'upload': 2,
            'chars': 1,
            'bots': 1
        },
        'DLP_PHONE_NUMBERS': True,
        'DLP_CC_NUMBERS': True,
        'DLP_PRIVATE_KEYS': True,
        'DLP_HASHES': True,
        'DLP_WINDOWS_CREDS': True,
        'DLP_LINUX_CREDS': True,
        'DLP_API': True,
        'DLP_LOG_LEAKED_DATA': True,
        'CHARS_CYRILLIC': True,
        'CHARS_INVISIBLE': True,
        'VERBOSE': 100
    }
}

#
# LLM 
#

# Prompt injection model file: a self-describing checkpoint (dict saved with torch.save) built by PyRASP Central
#   {'pyrasp_format': 1, 'arch': 'gpt-cls', 'tokenizer': 'gpt2',
#    'config': {'vocab_size', 'qkv_bias', 'context_length', 'emb_dim', 'n_layers', 'n_heads', 'drop_rate', 'pad_id'},
#    'state_dict': {...}}
# The architecture comes from 'config': any embedding size, number of layers or heads loads with no change here.
PROMPT_MODEL_FORMATS = (1,)
PROMPT_MODEL_ARCH = 'gpt-cls'

# Legacy prompt models (bare state_dict, up to 1.0.0) carry no configuration: they load with these fixed values
PROMPT_LEGACY_TOKENIZER = 'gpt2'
PROMPT_GPT_CONFIG = {
    'vocab_size': 50257,
    'qkv_bias': True,
    'context_length': 256,
    'emb_dim': 64,
    'n_layers': 8,
    'n_heads': 8,
    'drop_rate': 0.0,
    'pad_id': 50256
}

#
# JA4H FINGERPRINTS
#

JA4H_EMPTY_HASH = '0' * 12
 
JA4H_EXCLUDED = frozenset({'cookie', 'referer'})
 
JA4H_METHOD_CODES = {
    'CONNECT': 'co',
    'DELETE': 'de',
    'GET': 'ge',
    'HEAD': 'he',
    'OPTIONS': 'op',
    'PATCH': 'pa',
    'POST': 'po',
    'PUT': 'pu',
    'TRACE': 'tr',
}
 
JA4H_VERSION_CODES = {
    'HTTP/0.9': '09',
    'HTTP/1.0': '10',
    'HTTP/1.1': '11',
    'HTTP/2': '20',
    'HTTP/2.0': '20',
    'HTTP/3': '30',
    'HTTP/3.0': '30',
    'H2': '20',
    'H3': '30',
    '1.0': '10',
    '1.1': '11',
    '2': '20',
    '2.0': '20',
    '3': '30',
    '3.0': '30',
}

JA4H_AZURE_PLATFORM_HEADERS = {
    'exact': frozenset(
        {
            'disguised-host',
            'was-default-hostname',
            'client-ip',
            'x-client-ip',
            'x-client-port',
            'x-arr-log-id',
            'x-arr-ssl',
            'x-original-url',
            'x-waws-unencoded-url',
            'x-site-deployment-id',
            'x-appservice-proto',
            'x-forwarded-for',
            'x-forwarded-host',
            'x-forwarded-proto',
            'x-forwarded-tlsversion',
            'max-forwards',
        }
    ),
    'prefixes': ('x-ms-', 'x-azure-', 'x-fd-'),
}

#
# UNESCAPE
#

ESCAPE_SIMPLE = {'n': '\n', 't': '\t', 'r': '\r', 'b': '\b',
           'f': '\f', 'v': '\v', '0': '\0',
           '\\': '\\', "'": "'", '"': '"'}

ESCAPE_CODE = r'\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)'

#
# BOT DETECTION
#

BOTS_JA4H_PATTERNS = [
    # 1. No cookie, no referer, no Accept-Language, <=8 headers: curl/wget/requests shape
    r'^[a-z]{2}\d{2}nn0[0-8]0000_',
    # 2. Minimal header set (<=4 headers) regardless of anything else
    r'^[a-z]{2}\d{2}[cn][rn]0[0-4]',
    # 3. HTTP/2 or /3 with a thin header set - real browsers never do this over h2
    r'^[a-z]{2}(?:20|30)[cn][rn]0[0-6]',
    # 4. HTTP/1.0 client
    r'^[a-z]{2}10',
    # 5. POST with neither cookie nor referer (credential stuffing, form abuse)
    # r'^po\d{2}nn',
    # 6. Cookie header present but both cookie hashes null
    r'^[a-z]{2}\d{2}c[rn]\d{2}[a-z0-9]{4}_[0-9a-f]{12}_0{12}_0{12}$',
    # 7. No cookie flag but a non-null cookie hash
    r'^[a-z]{2}\d{2}n[rn]\d{2}[a-z0-9]{4}_[0-9a-f]{12}_(?!0{12})[0-9a-f]{12}',
    # 8. Absurd header count (>=20), typical of proxy chains and some scrapers
    r'^[a-z]{2}\d{2}[cn][rn][2-9]\d'
]