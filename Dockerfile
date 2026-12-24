FROM glpi/glpi:11.0.14

USER root
COPY plugin/mlabvuln /var/www/glpi/plugins/mlabvuln
# Behind Caddy: PHP must see HTTPS (secure session cookie, absolute URLs)
RUN echo 'SetEnvIf X-Forwarded-Proto "^https$" HTTPS=on' > /etc/apache2/conf-enabled/proxy-https.conf \
 && echo 'session.cookie_secure = On' > /usr/local/etc/php/conf.d/zz-prod.ini \
 && echo 'expose_php = Off' >> /usr/local/etc/php/conf.d/zz-prod.ini \
 && rm -rf /var/www/glpi/plugins/mlabvuln/tests
COPY docker/start.sh /opt/glpi/mlab-start.sh
USER www-data

# entrypoint installs / upgrades GLPI, then start.sh installs / upgrades the plugin
CMD ["/opt/glpi/mlab-start.sh"]
