# Outil de tests : client Docker qui pilote les conteneurs du lab via le socket
FROM docker:27-cli
RUN apk add --no-cache bash coreutils grep
COPY labctl.sh /usr/local/bin/labctl
RUN sed -i 's/\r$//' /usr/local/bin/labctl && chmod +x /usr/local/bin/labctl
ENTRYPOINT ["labctl"]
