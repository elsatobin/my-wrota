#!/usr/bin/env bash
set -euo pipefail

wrota init
wrota identity generate

# early-boot secrets need to decrypt before network is available
wrota secret group network --secrets wifi_ssid wifi_password --early-boot
wrota secret group mqtt --secrets mqtt_broker mqtt_token

wrota secret set wifi_ssid --value "MyHomeNetwork"
wrota secret set wifi_password --value "supersecret123"
wrota secret set mqtt_broker --value "mqtt://broker.local:1883"
wrota secret set mqtt_token --value "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."

wrota device new kitchen-sensor --groups network mqtt
wrota device new garage-sensor --groups network mqtt
wrota device new doorbell --groups network

wrota secret set doorbell_key --value "ring-ring-secret"
wrota device add-secret doorbell doorbell_key

mkdir -p devices
wrota bundle kitchen-sensor --output devices/kitchen-sensor.bundle
wrota bundle garage-sensor --output devices/garage-sensor.bundle
wrota bundle doorbell --output devices/doorbell.bundle

echo "done!"
find . -type f | head -20
