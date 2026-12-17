require 'openssl'

KEY = OpenSSL::PKey::RSA.new(2048)
EC = OpenSSL::PKey::EC.generate('prime256v1')
DIGEST = Digest::MD5.hexdigest('x')
TOKEN = JWT.encode({ sub: 1 }, KEY, 'RS256')
