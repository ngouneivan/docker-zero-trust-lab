# Autoscaler : pilote Docker par son socket pour ajouter ou retirer des pods web
FROM docker:27-cli
RUN apk add --no-cache bash coreutils
COPY asg.sh /usr/local/bin/asg
RUN sed -i 's/\r$//' /usr/local/bin/asg && chmod +x /usr/local/bin/asg
ENTRYPOINT ["asg"]
