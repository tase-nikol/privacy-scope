package app.privacyscope.libmatrix

import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * The documented opt-in for the platform TLS stack: javax.net.ssl.SSLParameters.setNamedGroups
 * (Java SE 20 API, present in the Android SDK), applied to every socket the factory creates.
 * Hybrid first, then the classical groups the platform offers by default.
 */
val OPT_IN_GROUPS = arrayOf("X25519MLKEM768", "X25519", "secp256r1", "secp384r1")

class NamedGroupsSocketFactory(private val delegate: SSLSocketFactory, private val groups: Array<String> = OPT_IN_GROUPS) : SSLSocketFactory() {
    private fun apply(s: Socket): Socket {
        if (s is SSLSocket) {
            val p = s.sslParameters
            p.namedGroups = groups // throws if the platform does not support the method or a group
            s.sslParameters = p
        }
        return s
    }

    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites
    override fun createSocket(s: Socket, host: String?, port: Int, autoClose: Boolean) = apply(delegate.createSocket(s, host, port, autoClose))
    override fun createSocket(host: String?, port: Int) = apply(delegate.createSocket(host, port))
    override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int) = apply(delegate.createSocket(host, port, localHost, localPort))
    override fun createSocket(host: InetAddress?, port: Int) = apply(delegate.createSocket(host, port))
    override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int) = apply(delegate.createSocket(address, port, localAddress, localPort))
    override fun createSocket(): Socket = apply(delegate.createSocket())
}
