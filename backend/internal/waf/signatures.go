package waf

import (
	"net/url"
	"regexp"
	"strings"
)

// Signatures are deliberately conservative: a false positive breaks a real
// customer's site, while a missed attack is still caught by the origin's own
// defences. Monitor mode lets owners test them first.

var sqliPatterns = compileAll(
	`\bunion\b[\s\S]{0,40}\bselect\b`,
	`\b(or|and)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+`,
	`'\s*(or|and)\s+'[^']*'\s*=\s*'`,
	`;\s*(drop|truncate|alter)\s+(table|database)\b`,
	`;\s*(delete\s+from|insert\s+into|update\s+\w+\s+set)\b`,
	`\b(sleep|benchmark|pg_sleep)\s*\(\s*\d`,
	`\bwaitfor\s+delay\b`,
	`\binformation_schema\b`,
	`\b(load_file\s*\(|into\s+outfile|into\s+dumpfile)`,
	`'\s*;?\s*--`,
	`'\s*\)\s*(or|and)\s`,
)

var xssPatterns = compileAll(
	`<\s*script\b`,
	`javascript\s*:`,
	`vbscript\s*:`,
	`\bon(error|load|mouseover|focus|click|toggle|animationstart|pointerover)\s*=`,
	`<\s*(iframe|object|embed|svg|math|base)\b`,
	`document\s*\.\s*(cookie|domain|write)`,
	`\beval\s*\(`,
)

var traversalPatterns = compileAll(
	`\.\.[/\\]`,
	`[/\\]\.\.$`,
	`/etc/(passwd|shadow|hosts)`,
	`(c:|%systemroot%)[/\\]windows`,
	`\x00`,
	`\bphp://(filter|input)`,
	`\b(file|expect|data)://`,
)

var cmdPatterns = compileAll(
	`(;|\|\||&&|\|)\s*(cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|ncat|python|perl|powershell|cmd)\b`,
	`\$\([^)]*\)`,
	"`[^`]{1,100}`",
	`\$\{(ifs|jndi)`,
)

var badBotMarkers = []string{
	"sqlmap", "nikto", "nmap", "masscan", "acunetix", "nessus", "openvas",
	"wpscan", "dirbuster", "gobuster", "ffuf", "feroxbuster", "zgrab",
	"havij", "nuclei", "w3af", "netsparker", "appscan", "commix", "jorgee",
	"zmeu", "morfeus", "fimap", "hydra",
}

// sensitivePaths are matched case-insensitively against the start of a path
// segment sequence; sensitiveSuffixes against the end of the path.
var sensitivePaths = []string{
	"/.env", "/.git", "/.svn", "/.hg", "/.htaccess", "/.htpasswd", "/.ds_store",
	"/.aws", "/.ssh", "/.idea", "/.vscode", "/wp-config.php", "/config.php.bak",
	"/phpinfo.php", "/server-status", "/server-info", "/web.config",
	"/composer.json", "/composer.lock", "/package-lock.json", "/docker-compose.yml",
	"/.dockerenv", "/id_rsa",
}

var sensitiveSuffixes = []string{
	".sql", ".bak", ".old", ".swp", ".backup", ".db", ".sqlite", ".pem", ".key", "~",
}

func compileAll(exprs ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(exprs))
	for i, e := range exprs {
		out[i] = regexp.MustCompile(`(?i)` + e)
	}
	return out
}

func matchAny(patterns []*regexp.Regexp, s string) string {
	for _, p := range patterns {
		if m := p.FindString(s); m != "" {
			return m
		}
	}
	return ""
}

// normalize undoes the encodings attackers use to slip past filters:
// double URL-encoding, "+" as space and SQL inline comments.
func normalize(s string) string {
	for range 2 {
		d, err := url.QueryUnescape(s)
		if err != nil || d == s {
			break
		}
		s = d
	}
	s = strings.ReplaceAll(s, "/**/", " ")
	return strings.ToLower(s)
}

func isBadBot(ua string) string {
	ua = strings.ToLower(ua)
	for _, m := range badBotMarkers {
		if strings.Contains(ua, m) {
			return m
		}
	}
	return ""
}

func isSensitivePath(p string) string {
	p = strings.ToLower(p)
	for _, s := range sensitivePaths {
		if strings.HasSuffix(p, s) || strings.Contains(p, s+"/") {
			return s
		}
	}
	// "/.env.local", "/.env.production"
	if strings.Contains(p, "/.env") {
		return "/.env"
	}
	for _, s := range sensitiveSuffixes {
		if strings.HasSuffix(p, s) {
			return s
		}
	}
	return ""
}
