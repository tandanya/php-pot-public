FROM php:8.3-apache

ARG SERVER_NAME=compute-archive.example.org

RUN a2enmod ssl rewrite headers && \
    a2disconf serve-cgi-bin && \
    printf "Listen 80\nListen 443\n" > /etc/apache2/ports.conf && \
    sed -i "s/AllowOverride None/AllowOverride All/g" /etc/apache2/apache2.conf && \
    printf "\nServerTokens Prod\nServerSignature Off\n" >> /etc/apache2/apache2.conf && \
    printf "expose_php = Off\nenable_post_data_reading = Off\npost_max_size = 0\nupload_max_filesize = 64M\nmax_input_vars = 100000\nmax_input_nesting_level = 1024\nsession.upload_progress.enabled = On\ndisplay_errors = Off\n" > /usr/local/etc/php/conf.d/99-honeypot.ini && \
    printf "<IfModule mpm_prefork_module>\nStartServers 4\nMinSpareServers 4\nMaxSpareServers 10\nMaxRequestWorkers 40\nMaxConnectionsPerChild 1000\n</IfModule>\nKeepAlive On\nMaxKeepAliveRequests 100\nKeepAliveTimeout 15\n" > /etc/apache2/mods-available/mpm_prefork.conf && \
    printf "<VirtualHost *:80>\nServerName ${SERVER_NAME}\nDocumentRoot /var/www/html\nAllowEncodedSlashes NoDecode\n<Directory /var/www/html>\nAllowOverride All\nRequire all granted\n</Directory>\n</VirtualHost>\n<VirtualHost *:443>\nServerName ${SERVER_NAME}\nDocumentRoot /var/www/html\nAllowEncodedSlashes NoDecode\nSSLEngine on\nSSLCertificateFile /etc/apache2/ssl/cert.pem\nSSLCertificateKeyFile /etc/apache2/ssl/key.pem\n<Directory /var/www/html>\nAllowOverride All\nRequire all granted\n</Directory>\n</VirtualHost>\n" > /etc/apache2/sites-available/000-default.conf
