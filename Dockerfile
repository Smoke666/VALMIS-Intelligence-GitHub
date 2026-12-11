FROM php:8.4-cli
RUN apt-get update && apt-get install -y --no-install-recommends libsqlite3-dev && docker-php-ext-install pdo_sqlite && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app app
COPY public public
USER www-data
CMD ["php", "-S", "0.0.0.0:8080", "-t", "public"]
