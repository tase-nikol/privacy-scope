package app.privacyscope.tls

/**
 * What kind of Encrypted Client Hello a connection carried, judged from cleartext only.
 *
 * Real ECH puts the ECH config's public name in the visible SNI; a client only has that config if it
 * got one, normally from the site's DNS HTTPS record. So: an SNI that is a public name seen in an ECH
 * config means REAL; an SNI whose HTTPS record was seen without an ECH config means GREASE (a decoy
 * extension, as Chrome sends in most hellos). Without the DNS answer (DNS over HTTPS, cached, or
 * lookup before capture) it stays UNVERIFIED.
 */
enum class EchKind { NONE, GREASE, REAL, UNVERIFIED }
