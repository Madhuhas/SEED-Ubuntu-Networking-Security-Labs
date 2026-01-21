#!/bin/bash

echo "Sending ICMP traffic..."
ping -c 4 128.230.0.10

echo "Sending HTTP request..."
curl http://128.230.0.10

echo "Traffic generation complete."
