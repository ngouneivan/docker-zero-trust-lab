# Console web du lab (http://localhost:8000) : serveur Python sans dépendance
# + labctl, qu'elle lance pour chaque bouton (liste blanche d'actions)
FROM docker:27-cli
RUN apk add --no-cache bash coreutils grep python3
COPY labctl/labctl.sh /opt/labctl/labctl.sh
COPY console/serveur.py console/page.html /opt/console/
RUN sed -i 's/\r$//' /opt/labctl/labctl.sh /opt/console/serveur.py && chmod +x /opt/labctl/labctl.sh
EXPOSE 8000
CMD ["python3", "/opt/console/serveur.py"]
