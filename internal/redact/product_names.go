package redact

import (
	"regexp"
	"strings"
	"unicode"
)

// productNames are products and services that are named all over a client's
// files, and by which accounts and tenants are named as well: CORP\veeam,
// jira.example.com. Such a name says nothing about the client, so it is not
// searched for on its own.
var productNames = wordSet(`veeam splunk zabbix jira confluence bitbucket bamboo sharepoint onedrive kubernetes kube kubelet k8s jenkins gitlab github gitea grafana nagios icinga oracle docker podman ansible terraform vagrant packer consul nomad
	puppet chef saltstack rancher openshift helm argocd prometheus alertmanager influxdb telegraf elastic elasticsearch logstash kibana filebeat fluentd graylog datadog newrelic dynatrace appdynamics solarwinds orion prtg cacti
	librenms observium sentry pagerduty opsgenie statuspage postgres postgresql mysql mariadb mongodb mongo redis memcached cassandra couchdb rabbitmq activemq kafka zookeeper hadoop spark airflow snowflake databricks tableau powerbi
	qlik looker sqlserver mssql sybase db2 informix teradata vertica clickhouse nginx apache httpd tomcat jboss wildfly weblogic websphere glassfish jetty haproxy traefik varnish squid envoy istio keycloak okta duo auth0 onelogin
	pingfederate pingid cyberark hashicorp vault bitwarden keepass lastpass 1password thycotic delinea beyondtrust bomgar teamviewer anydesk screenconnect connectwise splashtop logmein vmware vcenter vsphere esxi horizon citrix xenapp
	xendesktop netscaler hyperv proxmox nutanix veritas backupexec netbackup commvault acronis rubrik cohesity datto arcserve synology qnap netapp truenas fortinet fortigate fortiadc fortimanager paloalto panorama checkpoint sophos
	cisco meraki umbrella anyconnect juniper aruba mikrotik ubiquiti unifi pfsense opnsense sonicwall barracuda mimecast proofpoint zscaler cloudflare akamai crowdstrike falcon sentinelone carbonblack cylance defender symantec mcafee
	trellix trendmicro kaspersky eset bitdefender malwarebytes qualys nessus tenable rapid7 nexpose openvas wazuh ossec suricata snort zeek qradar arcsight logrhythm sumologic exchange outlook office365 o365 azuread entra intune sccm
	mecm wsus adfs adsync dirsync aadconnect skype lync msteams slack zoom webex dropbox box egnyte salesforce hubspot zendesk freshdesk servicenow remedy manageengine servicedesk desktopcentral adaudit adselfservice spiceworks lansweeper
	otrs redmine trello asana workday netsuite sap hana successfactors ariba concur dynamics navision sage quickbooks xero odoo magento shopify wordpress drupal joomla moodle blackboard nextcloud owncloud seafile sonarqube nexus artifactory
	harbor teamcity octopus octopusdeploy travis circleci azuredevops vsts subversion mercurial perforce crucible fisheye mattermost rocketchat papercut printix nintex laserfiche docusign documentum opentext alfresco filezilla winscp putty
	mobaxterm wireshark metasploit burpsuite bloodhound sqlite firebase supabase heroku netlify vercel digitalocean linode openstack cloudera talend informatica mulesoft biztalk tibco boomi splunkforwarder rundeck foreman katello`)

// systemUsers are the users a system or a package makes, as they stand in
// every /etc/passwd.
var systemUsers = wordSet(`www-data nobody nogroup daemon sync games lpadmin uucp proxy gnats irc list systemd-network systemd-resolve systemd-timesync systemd-coredump systemd-oom systemd-bus-proxy messagebus syslog sshd _apt uuidd tcpdump
	landscape pollinate fwupd-refresh usbmux dnsmasq avahi avahi-autoipd rtkit cups-pk-helper cups-browsed speech-dispatcher kernoops saned hplip whoopsie colord geoclue pulse gnome-initial-setup gnome-remote-desktop lightdm sddm polkitd
	halt shutdown operator adm chrony ntp postfix dovecot dovenull exim debian-exim debian-tor opendkim opendmarc named bind unbound rpcuser rpcbind statd nfsnobody libstoragemgmt cockpit-ws cockpit-wsinstance sssd setroubleshoot pcp
	clevis unbound tss flatpak insights rngd ec2-user ec2-instance-connect ubuntu centos fedora debian vagrant cloud-user azureuser lxd lxc-dnsmasq libvirt-qemu libvirt-dnsmasq qemu radvd strongswan openvpn nm-openvpn freerad stunnel4
	ftpuser vsftpd proftpd sftpuser mailnull smmsp maildrop amavis clamav spamassassin debian-spamd memcache epmd _chrony _ssh _rpc _flatpak git-daemon gitlog gitdaemon httpfs mapred yarn hdfs hive impala oozie solr jetty tomcat8 tomcat9`)

// isProductName reports whether name is one of productNames, with a number
// behind it or not: "veeam", "Splunk2".
func isProductName(name string) bool {
	name = strings.ToLower(name)
	return productNames[name] || productNames[strings.TrimRight(name, "0123456789")]
}

var (
	// codeValueRe is a number in hex, or a member of an object.
	codeValueRe = regexp.MustCompile(`^0x[0-9a-fA-F]{1,16}[uUlL]*$|^\$?(?:self|this|args|opts|config|cfg|settings|env)(?:\.|->)\w+$`)
	// codeSnakeRe and codeCamelRe are names of letters: "user_password",
	// "challengePassword".
	codeSnakeRe = regexp.MustCompile(`^_{0,2}(?:[A-Za-z]+_)*(?i:pass|passwd|password|pwd|secret|token|key|user|name|hash)(?:_[A-Za-z]+)*$`)
	codeCamelRe = regexp.MustCompile(`^[a-z]+(?:[A-Z]+[a-z]*)+$`)
)

// isEverydayValue reports whether a value that stood behind the label of a
// secret is still not searched for in other text: a word of a language, the
// name of a product or of a user every system has, or a name or a number in code. It stays hidden next to
// its label.
func isEverydayValue(val string) bool {
	if isTypeName(val) || codeValueRe.MatchString(val) || codeSnakeRe.MatchString(val) || codeCamelRe.MatchString(val) && !isMixedLetters(val) || systemUsers[strings.ToLower(val)] {
		return true
	}
	if strings.ContainsFunc(val, func(r rune) bool { return !unicode.IsLetter(r) }) {
		return false
	}
	low := strings.ToLower(val)
	written := val == low || val == strings.ToUpper(val) || val[1:] == low[1:]
	return written && commonWords()[low] || productNames[low]
}
