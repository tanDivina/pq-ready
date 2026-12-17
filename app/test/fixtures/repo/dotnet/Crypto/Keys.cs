using System.Security.Cryptography;
using System.Security.Authentication;

public static class Keys {
    public static RSA Rsa() => RSA.Create(2048);
    public static ECDsa Ec() => ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public static ECDiffieHellman Dh() => ECDiffieHellman.Create();
    public static byte[] Sha1(byte[] d) => SHA1.HashData(d);
    public static SslProtocols Proto = SslProtocols.Tls11 | SslProtocols.Tls12;
}
