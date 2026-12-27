package redact

import (
	"strings"
	"testing"
)

func TestAppSecrets(t *testing.T) {
	const hex = "4f3c2b1a9d8e7f605a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b"
	const mixed = "Xk9mQ2vL8pR4tW6yB3nC5dF7gH1jK0lZ"
	for _, tt := range [][2]string{
		{"JWT_SECRET=" + mixed, mixed}, {"NEXTAUTH_SECRET=" + mixed, mixed}, {"API_SECRET=Xk9mQ2vL8pR4tW6yB3n", "Xk9mQ2vL8pR4tW6yB3n"}, {"ENCRYPTION_KEY='" + mixed + "'", mixed}, {`"jwtSecret": "` + mixed + `"`, mixed},
		{"SECRET_KEY_BASE: " + hex, hex}, {"MASTER_KEY=" + hex[:32], hex[:32]}, {"signing_key => 'aB3/dE5+gH7jK9lM1nO2='", "aB3/dE5+gH7jK9lM1nO2="}, {"JWT_SECRET=S3cure!Harbor#Lamp", "S3cure!Harbor#Lamp"},
		{`{"refresh_token":"` + mixed + `"}`, mixed}, {`<machineKey validationKey="` + strings.ToUpper(hex) + `" decryptionKey="x"`, strings.ToUpper(hex)}, {`decryptionKey="` + hex[:48] + `"`, hex[:48]},
		{"SSHPASS='Harbor2030'", "Harbor2030"}, {"export SSHPASS=Harbor2030", "Harbor2030"}, {"REDIS_AUTH=Harbor2032", "Harbor2032"}, {"redis-cli -h 10.1.2.3 -a Harbor2033 ping", "Harbor2033"},
		{"redis-server --requirepass Harbor2037", "Harbor2037"}, {"requirepass Harbor2037\n", "Harbor2037"}, {`{"user":"x","pass":"Harbor2026x"}`, "Harbor2026x"},
		{"enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM", "X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM"},
		{"username x secret 8 $8$dsYGNam3K1SIJO$7nv/35M/qr6t.dVc7UY9zrJDWRVqncHub1PE9UlMQFs", "7nv/35M/qr6t.dVc7UY9zrJDWRVqncHub1PE9UlMQFs"},
		{"SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0$Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=:YmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=", "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="},
		{"CREATE ROLE app PASSWORD 'md58846f7eaee8fb117ad06bdd830b7586c';", "8846f7eaee8fb117ad06bdd830b7586c"}, {" rolpassword\n postgres | md58846f7eaee8fb117ad06bdd830b7586c", "8846f7eaee8fb117ad06bdd830b7586c"},
		{`Authorization: Digest username="bob", realm="x", nonce="abc", uri="/", response="8846f7eaee8fb117ad06bdd830b7586c"`, "8846f7eaee8fb117ad06bdd830b7586c"},
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, tt[0]); strings.Contains(out, tt[1]) {
			t.Errorf("%q was sent as %q", tt[0], out)
		}
		if i := strings.Index(tt[0], tt[1]); strings.HasSuffix(tt[0][:i], "$") || strings.HasSuffix(tt[0][:i], "md5") {
			continue // a part of the hash
		}
		if out := hidden(t, e, "again "+tt[1]+" here"); strings.Contains(out, tt[1]) {
			t.Errorf("%q is not hidden on its own later", tt[1])
		}
	}
	unchanged(t,
		"JWT_SECRET=${JWT_SECRET}", "JWT_SECRET=$JWT_SECRET", "jwt_secret = os.environ['JWT_SECRET1']", "JWT_SECRET=changeme", "name_secret: my-app-secret-2024", "token: "+mixed, "secret: "+mixed, "PUBLIC_KEY="+mixed, "primary_key=user_id_2024_table",
		"ENCRYPTION_KEY=/run/secrets/key1", "client_secret_name: prod-secret-v2-eu", "foreign_key: orders2024", `validationKey="AutoGenerate,IsolateApps"`, "SSHPASS=$PASS", "redis-cli -a $PASS", "requirepass <password>", `"pass": "string"`, `"pass": true`, `{"pass":"passed"}`,
		"md58846f7eaee8fb117ad06bdd830b7586c", "encryption_key=config.Keys.Primary2", "jwtSecret = getSecret('x1')", "SORT_KEY=created_at_2024_desc", "nonce=8846f7eaee8fb117ad06bdd830b7586c", "api_secret_arn: arn:aws:x", "encryptionKey: encryptionKey1024",
	)
}
