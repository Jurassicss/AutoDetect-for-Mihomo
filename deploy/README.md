# Развёртывание AutoDetect для Mihomo / Clash

Это руководство описывает установку AutoDetect и подключение списков доменов к Mihomo/Clash. Основная классификация выполняется российским Controller. Дополнительные SSH-проверки необязательны. Для полного примера клиентского DNS и rule-provider см. [инструкцию Mihomo / Clash](../docs/MIHOMO.md).

Не публикуйте `.env`, конфигурацию с секретами, приватные SSH-ключи или URL с токеном. В примерах используются заполнители.

## Требования

- Linux-сервер с Docker Compose v2.
- Действительный TLS-сертификат для публичного адреса AutoDetect.
- Mihomo/Clash-конфигурация с proxy group (в примерах она называется `PROXY`).
- Для российской проверки: исходящий доступ Controller в интернет из нужной сети. Отдельная служба Probe не требуется.
- Дополнительно, если нужна проверка из других сетей: SSH-доступ к узлам, где уже есть Python 3 и `timeout`. AutoDetect ничего на этих узлах не устанавливает.

## Новая установка

Получите публичный репозиторий и перейдите в каталог проекта. Создайте конфигурацию и случайные секреты:

```sh
git clone https://github.com/Jurassicss/AutoDetect-for-Mihomo.git
cd AutoDetect-for-Mihomo
sh deploy/new-env.sh .env
cp config.docker.example.yaml config.yaml
chmod 600 .env
```

Скрипт создаёт отдельные секреты для PostgreSQL, DoH, административного API и overlay. Храните `.env` вне Git. В `config.yaml` укажите собственный HTTPS-адрес в `public_url`, оставьте административный listener на loopback и включите российскую проверку (`verification.enabled: true`). Интервалы и лимиты настройки описаны в конфигурационном примере.

Запустите приложение и проверьте состояние:

```sh
docker compose up --build -d
docker compose ps
docker compose logs --tail=100 autodetect
docker compose exec -T autodetect autodetect status
```

Compose публикует HTTP приложения на `127.0.0.1:18080`; PostgreSQL доступен только внутри Compose-сети. Перед публичным использованием настройте TLS reverse proxy.

## TLS reverse proxy через Nginx

Сначала получите и проверьте сертификат для своего имени хоста у выбранного вами CA. Только после этого добавьте HTTPS server block и проверьте конфигурацию (`nginx -t`) перед reload. Пример проксирует публичные DoH и rule-provider endpoints; административный API не публикуется. Замените `autodetect.example.net` на своё имя:

```nginx
server {
    listen 443 ssl;
    server_name autodetect.example.net;

    ssl_certificate     /etc/letsencrypt/live/autodetect.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/autodetect.example.net/privkey.pem;

    location / { return 404; }

    # DoH URL содержит токен в пути; не записывайте URI в access log.
    location ^~ /dns-query/ {
        access_log off;
        proxy_pass http://127.0.0.1:18080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location ^~ /rules/ {
        proxy_pass http://127.0.0.1:18080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    # Добавляйте только при включённом overlay. URL может содержать секрет.
    location ^~ /subscription/clash {
        access_log off;
        proxy_pass http://127.0.0.1:18080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Этот пример не включает порт 80 и автоматическое получение сертификата: настройте проверку домена средствами своего CA до активации HTTPS блока. После добавления:

```sh
sudo nginx -t
sudo systemctl reload nginx
```

DoH URL имеет форму `https://YOUR-HOST/dns-query/YOUR-DOH-TOKEN`. Используйте отдельный секретный токен из своего окружения. Не помещайте его в query-параметр. Отключите журналирование URI и на любом другом reverse proxy, который обрабатывает DoH или секретный URL подписки.

## Подключение Mihomo / Clash

Следуйте [пошаговой инструкции Mihomo / Clash](../docs/MIHOMO.md): там приведены provider, порядок правил, DNS с сохранением локальных зон и команды диагностики. Вкратце, добавьте HTTP provider для `/rules/proxy-domains.yaml`, правило `RULE-SET` поставьте до `MATCH`, а локальные DNS-зоны оставьте на системном DNS согласно используемому клиенту. Не заменяйте свой DNS-блок целиком без переноса локальных настроек. Сначала проверьте результат в отдельном профиле.

## Управление и проверка

В установке Docker Compose CLI запускается внутри контейнера:

```sh
docker compose exec -T autodetect autodetect status
docker compose exec -T autodetect autodetect domains list
docker compose exec -T autodetect autodetect domains explain example.com
docker compose exec -T autodetect autodetect rules export
docker compose exec -T autodetect autodetect check example.com
```

Интерактивная консоль:

```sh
docker compose exec autodetect autodetect
```

`domains explain` показывает последнюю причину и результаты доступных сетевых проверок. `check` запускает диагностику, но сама по себе не задаёт маршрут. Наблюдаемые запросы поступают в базу, если клиент действительно использует DoH AutoDetect; домены из GEOSITE и других rule-set автоматически в базу не импортируются. Кандидата можно добавить командой `domains add example.com`.

Автоматическое изменение списка требует двух согласованных российских проверок. Если домен подтверждённо стал доступен из России, автоматическое правило PROXY снимается; ручное решение PROXY сохраняется. Неопределённый ответ не снимает правило. Интервал полного повторного обхода настраивается в секции `verification`. Подробности и меню управления описаны в [операционном руководстве](OPERATIONS.md).

## SSH-проверки

SSH-проверки — дополнительный источник наблюдений и не блокируют основную российскую проверку при недоступности узла. Добавляйте несколько серверов через меню «SSH серверы». На каждом узле должны уже быть SSH, Python 3 и `timeout`; агент не устанавливается. Настройте проверку host key через `known_hosts`; не отключайте её. Приватный ключ храните с ограниченными правами, вне репозитория.

## Обновление существующей установки и схемы

Сделайте резервную копию перед обновлением. SQL в init-каталоге PostgreSQL выполняется автоматически только при первом создании пустого тома. Для существующей базы применяйте только отсутствующие миграции по возрастанию номера, не удаляйте volumes.

Если применены миграции 001–008, можно запустить 009 отдельно:

```sh
docker compose exec -T db pg_dump -U autodetect -d autodetect -Fc > "autodetect-before-009-$(date +%Y%m%d-%H%M%S).dump"
docker compose exec -T db psql -U autodetect -d autodetect -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/009_measurement_latest.sql
docker compose exec -T db psql -U autodetect -d autodetect -v ON_ERROR_STOP=1 -c "SELECT indisvalid FROM pg_index WHERE indexrelid=to_regclass('external_measurements_domain_latest_idx')"
```

Миграция 009 создаёт индекс `CONCURRENTLY` и не должна запускаться внутри явной транзакции. Проверка должна вернуть `t`: `IF NOT EXISTS` пропускает даже невалидный индекс, оставшийся после неудачного создания. Если получено `f`, сначала устраните причину ошибки и пересоздайте индекс; одного повторного запуска недостаточно. Миграция 007 транзакционно заменяет ограничение; если схема менялась вручную, предварительно сверьте её с SQL. Для более старой базы сначала выясните, какие миграции уже применены, затем выполняйте только недостающие файлы по порядку. Архив базы храните вне каталога проекта с ограниченными правами. Если имена Compose-сервисов или путь SQL отличаются, проверьте свой `docker-compose.yml`.

## Резервная копия

Команда `backup` выполняется одноразовым контейнером с конфигурацией и окружением Compose. Сначала остановите приложение, оставив PostgreSQL работающим. Укажите новое имя каталога, которого ещё нет:

```sh
docker compose stop autodetect
docker compose run --rm --no-deps autodetect backup /app/backups/snapshot-NEW
docker compose up -d autodetect
docker compose cp autodetect:/app/backups/snapshot-NEW ./snapshot-NEW
```

Затем проверьте наличие файлов и ограничьте доступ к каталогу архива. Резервная копия не включает секреты окружения и приватные SSH-ключи: сохраните `.env` и ключи отдельно в защищённом месте. Обычная команда `docker compose down` сохраняет volumes; не применяйте `docker compose down -v` при обновлении или откате, поскольку это удалит данные базы и правил.

## Границы возможностей

- GeoIP-фильтр опционален и требует MMDB-файла, который оператор получает и обновляет отдельно.
- Старый Probe не является обязательной частью Controller-проверки.
- IP rule-provider зарезервирован; текущая версия выдаёт пустой IP-набор.
- Mihomo/Clash забирает обновлённый rule-provider по своему интервалу и в соответствии с поддержкой конкретной версии клиента.
