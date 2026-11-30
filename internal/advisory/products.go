// Turning what Nmap saw into the product names CVE data uses.

package advisory

import (
	"slices"
	"strings"

	"github.com/nuqs-org/nuqs/internal/model"
)

// Common is the list of network products "nuqs update" always downloads CVEs
// for, as "vendor:product" in CVE data. Products seen in saved scans are
// added on top, so anything Nmap finds on your network gets covered too.
var Common = []string{
	"openbsd:openssh", "dropbear_ssh_project:dropbear_ssh",
	"apache:http_server", "f5:nginx", "nginx:nginx", "lighttpd:lighttpd", "microsoft:internet_information_services",
	"apache:tomcat", "eclipse:jetty", "caddyserver:caddy", "squid-cache:squid", "haproxy:haproxy", "php:php",
	"beasts:vsftpd", "proftpd:proftpd", "pureftpd:pure-ftpd", "filezilla-project:filezilla_server",
	"redis:redis", "mongodb:mongodb", "elastic:elasticsearch", "memcached:memcached",
	"oracle:mysql", "mariadb:mariadb", "postgresql:postgresql", "apache:couchdb", "influxdata:influxdb",
	"exim:exim", "postfix:postfix", "dovecot:dovecot", "isc:bind", "thekelleys:dnsmasq",
	"samba:samba", "openvpn:openvpn", "vmware:rabbitmq", "grafana:grafana", "jenkins:jenkins",
	"gitlab:gitlab", "zabbix:zabbix", "openssl:openssl", "nodejs:node.js", "minio:minio",
	"apache:activemq", "apache:solr", "docker:docker", "kubernetes:kubernetes", "etcd-io:etcd",
}

// aliases maps a "vendor:product" Nmap uses to the names CVE data uses. Nmap's
// CPE names are older and sometimes differ, and CVE data itself changed some
// names over time (nginx moved from nginx:nginx to f5:nginx).
var aliases = map[string][]string{
	"matt_johnston:dropbear_ssh_server": {"dropbear_ssh_project:dropbear_ssh"},
	"igor_sysoev:nginx":                 {"f5:nginx", "nginx:nginx"},
	"nginx:nginx":                       {"f5:nginx", "nginx:nginx"},
	"f5:nginx":                          {"f5:nginx", "nginx:nginx"},
	"redislabs:redis":                   {"redis:redis", "redislabs:redis"},
	"redis:redis":                       {"redis:redis", "redislabs:redis"},
	"elasticsearch:elasticsearch":       {"elastic:elasticsearch", "elasticsearch:elasticsearch"},
	"elastic:elasticsearch":             {"elastic:elasticsearch", "elasticsearch:elasticsearch"},
	"mysql:mysql":                       {"oracle:mysql", "mysql:mysql"},
	"oracle:mysql":                      {"oracle:mysql", "mysql:mysql"},
	"microsoft:iis":                     {"microsoft:internet_information_services", "microsoft:iis"},
	"vsftpd:vsftpd":                     {"beasts:vsftpd"},
	"pivotal_software:rabbitmq":         {"vmware:rabbitmq", "pivotal_software:rabbitmq"},
}

// byName maps Nmap's product names (lowercase) to CVE data names, for
// services where Nmap gave a product but no CPE.
var byName = map[string][]string{
	"openssh":                {"openbsd:openssh"},
	"dropbear sshd":          {"dropbear_ssh_project:dropbear_ssh"},
	"apache httpd":           {"apache:http_server"},
	"nginx":                  {"f5:nginx", "nginx:nginx"},
	"lighttpd":               {"lighttpd:lighttpd"},
	"microsoft iis httpd":    {"microsoft:internet_information_services", "microsoft:iis"},
	"apache tomcat":          {"apache:tomcat"},
	"jetty":                  {"eclipse:jetty"},
	"squid http proxy":       {"squid-cache:squid"},
	"vsftpd":                 {"beasts:vsftpd"},
	"proftpd":                {"proftpd:proftpd"},
	"pure-ftpd":              {"pureftpd:pure-ftpd"},
	"redis key-value store":  {"redis:redis", "redislabs:redis"},
	"mongodb":                {"mongodb:mongodb"},
	"elasticsearch rest api": {"elastic:elasticsearch", "elasticsearch:elasticsearch"},
	"memcached":              {"memcached:memcached"},
	"mysql":                  {"oracle:mysql", "mysql:mysql"},
	"mariadb":                {"mariadb:mariadb"},
	"postgresql db":          {"postgresql:postgresql"},
	"exim smtpd":             {"exim:exim"},
	"postfix smtpd":          {"postfix:postfix"},
	"dovecot imapd":          {"dovecot:dovecot"},
	"dovecot pop3d":          {"dovecot:dovecot"},
	"isc bind":               {"isc:bind"},
	"dnsmasq":                {"thekelleys:dnsmasq"},
	"samba smbd":             {"samba:samba"},
}

// Identify works out which product a service runs, as "vendor:product" names
// in CVE data, and its version. Nmap's CPE wins, its product name is the
// fallback. ver is empty when Nmap didn't see a version.
func Identify(svc model.Service) (keys []string, ver string) {
	if vendor, product, v, ok := parseCPE(svc.CPE); ok {
		key := vendor + ":" + product
		keys = append(keys, key)
		keys = append(keys, aliases[key]...)
		ver = v
	}
	keys = append(keys, byName[strings.ToLower(strings.TrimSpace(svc.Product))]...)
	if ver == "" {
		ver, _, _ = strings.Cut(strings.TrimSpace(svc.Version), " ")
	}
	ver = strings.TrimPrefix(ver, "v")
	slices.Sort(keys)
	return slices.Compact(keys), ver
}

// KeysFor returns the CVE data names to download for a product Nmap named,
// from its CPE and its product name. "nuqs update" uses it on the saved scans.
func KeysFor(name, cpe string) []string {
	keys, _ := Identify(model.Service{Product: name, CPE: cpe})
	return keys
}

// parseCPE reads "cpe:/a:vendor:product:version" (Nmap's CPE 2.2 style) and
// "cpe:2.3:a:vendor:product:version:..." (CVE data's style). Only
// applications ("a") count, an OS or hardware CPE doesn't name the service.
func parseCPE(cpe string) (vendor, product, ver string, ok bool) {
	cpe = strings.ToLower(strings.TrimSpace(cpe))
	var rest string
	switch {
	case strings.HasPrefix(cpe, "cpe:/a:"):
		rest = strings.TrimPrefix(cpe, "cpe:/a:")
	case strings.HasPrefix(cpe, "cpe:2.3:a:"):
		rest = strings.TrimPrefix(cpe, "cpe:2.3:a:")
	default:
		return "", "", "", false
	}
	parts := strings.Split(rest, ":")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", false
	}
	if len(parts) > 2 && parts[2] != "*" && parts[2] != "-" {
		ver = parts[2]
	}
	return parts[0], parts[1], ver, true
}
