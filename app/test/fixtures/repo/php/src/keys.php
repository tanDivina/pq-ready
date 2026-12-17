<?php
$res = openssl_pkey_new(["private_key_bits" => 2048, "private_key_type" => OPENSSL_KEYTYPE_RSA]);
openssl_public_encrypt($data, $encrypted, $pub);
$h = md5($password);
$enc = openssl_encrypt($data, 'aes-128-cbc', $key, 0, $iv);
