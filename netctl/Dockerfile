# Image « plan de contrôle réseau » : routeur du VPC et sidecars Security Group
FROM alpine:3.20
RUN apk add --no-cache iptables iproute2 python3
COPY netctl/ /opt/netctl/
RUN sed -i 's/\r$//' /opt/netctl/* && chmod +x /opt/netctl/*.sh /opt/netctl/flowlog.py
