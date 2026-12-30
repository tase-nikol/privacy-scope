OPENSSL ?= $(shell brew --prefix openssl 2>/dev/null || echo /usr/local/opt/openssl)
CFLAGS ?= -O2 -Wall -Wextra -Wno-gnu-statement-expression -I$(OPENSSL)/include
LDFLAGS ?= -L$(OPENSSL)/lib -Wl,-rpath,$(OPENSSL)/lib
LDLIBS = -lssl -lcrypto -lpthread

tls_mirror: tls_mirror.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

# Local test CA and an ECDSA P-256 server certificate for 10.0.2.2 (emulator host) and 127.0.0.1.
# The keys never leave this folder and are gitignored; the CA is trusted only by the test apps.
certs: certs/server.pem
certs/server.pem:
	mkdir -p certs
	$(OPENSSL)/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
	  -subj "/CN=PrivacyScope libmatrix test CA" -keyout certs/ca.key -out certs/ca.pem \
	  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
	$(OPENSSL)/bin/openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	  -subj "/CN=10.0.2.2" -keyout certs/server.key -out certs/server.csr
	printf 'subjectAltName=IP:10.0.2.2,IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > certs/ext.cnf
	$(OPENSSL)/bin/openssl x509 -req -in certs/server.csr -CA certs/ca.pem -CAkey certs/ca.key -CAcreateserial \
	  -days 397 -extfile certs/ext.cnf -out certs/server.pem
	rm -f certs/server.csr certs/ext.cnf certs/ca.srl

clean:
	rm -f tls_mirror

.PHONY: certs clean
