#!/bin/sh
openssl genrsa -out server.key 2048
openssl req -new -newkey rsa:4096 -nodes -keyout a.key -out a.csr
ssh-keygen -t ecdsa -b 384 -f id_deploy
openssl genpkey -algorithm ML-DSA-65 -out pq.key
