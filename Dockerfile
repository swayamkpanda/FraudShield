FROM php:8.2-apache

RUN docker-php-ext-install pdo_mysql mysqli

RUN a2enmod rewrite

WORKDIR /var/www/html

COPY . /var/www/html/

# Allow .htaccess rules
RUN sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/s/AllowOverride None/AllowOverride All/' /etc/apache2/apache2.conf

RUN chown -R www-data:www-data /var/www/html

CMD ["bash", "-c", "PORT=${PORT:-8080}; sed -i -E \"s/Listen [0-9]+/Listen ${PORT}/\" /etc/apache2/ports.conf; sed -i -E \"s/:[0-9]+>/:${PORT}>/\" /etc/apache2/sites-available/000-default.conf; php /var/www/html/database/init.php || true; apache2-foreground"]
