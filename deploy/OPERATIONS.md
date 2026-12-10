# Управление установленным AutoDetect

Команды выполняются по SSH на сервере. После установки операционного скрипта запускайте его через `sudo autodetectctl`. Фактические пути конфигурации и секретов различаются между установками: проверьте unit командой `sudo systemctl cat autodetect`. Не публикуйте environment-файл и URL с токенами.

## Состояние сервиса

```sh
sudo systemctl status autodetect --no-pager
sudo journalctl -u autodetect -n 50 --no-pager
sudo autodetectctl status
sudo autodetectctl config
sudo autodetectctl rules export
```

Проверьте доступность базы, число DNS-запросов и время последнего запроса. Если запросов нет, подключённый клиент может не отправлять DNS через AutoDetect. `rules export` показывает списки AutoDetect; правила GEOSITE принадлежат клиентской конфигурации Mihomo.

## Консоль управления

Запустите `sudo autodetectctl tui`. В консоли доступны обзор, поиск доменов, правила, исключения проверки, SSH-серверы, интеграция 3x-ui и справка.

В списке доменов `/` открывает поиск, стрелки влево/вправо листают страницы, Enter показывает детали и причину проверки. `A` ставит кандидатов на проверку. В карточке `T` повторно ставит домен в очередь. `P` и `D` задают ручной маршрут после подтверждения. Ручное решение имеет приоритет над автоматической проверкой. Esc возвращает назад.

## Домены и маршруты

```sh
sudo autodetectctl domains list
sudo autodetectctl domains list blocked
sudo autodetectctl domains list geo_restricted
sudo autodetectctl domains list available 100
sudo autodetectctl domains show example.com
sudo autodetectctl domains explain example.com
sudo autodetectctl domains add example.com www.example.com
sudo autodetectctl check example.com
sudo autodetectctl domains proxy example.com
sudo autodetectctl domains direct example.com
sudo autodetectctl rules export
```

`domains explain` показывает сохранённую причину и сетевые ответы. `check` запускает разовую проверку и сам не меняет маршрут. `domains add` ставит кандидатов в серверную очередь, когда клиент пока не отправляет DNS через AutoDetect.

Для автоматического изменения маршрута нужны два согласованных российских раунда. Обычный HTTP 404 может означать, что узел доступен, хотя страницы по пути `/` нет. TLS-ошибка, CAPTCHA, HTTP 403, ограничение частоты и сбой страницы имеют отдельные причины. Неоднозначный результат сам по себе не снимает автоматическое PROXY правило.

Если домен с автоматическим PROXY подтвердился доступным из России, он исключается из автоматически публикуемого PROXY списка. Изменение увидит клиент при следующем обновлении provider. Ручной PROXY автоматически не снимается.

## Интервалы и фильтры

Основная проверка выполняется российским Controller при `verification.enabled: true`; отдельный Probe не требуется. Параметры находятся в секции `verification` конфигурации:

- `confirmation_interval_seconds` — пауза между подтверждениями;
- `candidate_interval_seconds` — интервал повторной проверки кандидата;
- `error_interval_seconds` — повторная попытка после неоднозначного ответа;
- `recheck_interval_seconds` — интервал полного повторного обхода подтверждённых доменов;
- `minimum_spacing_seconds` — минимальная пауза между стартами проверок.

Чтобы изменить YAML, сначала выясните фактический путь из systemd unit и используйте `sudoedit`. После изменения перезапустите службу и проверьте журнал:

```sh
sudo systemctl cat autodetect
sudoedit /etc/autodetect/config.yaml
sudo systemctl restart autodetect
sudo autodetectctl status
sudo journalctl -u autodetect -n 50 --no-pager
```

`/etc/autodetect/config.yaml` — только пример: используйте путь из своего unit. Исключения, изменённые через TUI/API, хранятся в PostgreSQL и могут иметь приоритет над YAML. Изменяйте их через экран «Исключения проверки»; не редактируйте PostgreSQL вручную.

## Дополнительные SSH-проверки

Зарубежная SSH-проверка необязательна и дополняет российскую. На узле должны уже быть SSH, Python 3 и `timeout`; AutoDetect не устанавливает агент. HTTPS-запросы используют проверку сертификатов и безопасные редиректы.

В `sudo autodetectctl tui` откройте «SSH серверы»: `A` добавляет узел, Enter редактирует, пробел включает или выключает, `D` удаляет после подтверждения, `T` проверяет подключение, `C` задаёт общий предел одновременных подключений. Укажите адрес, пользователя, порт, приватный ключ и `known_hosts`. Проверка host key обязательна. Ключ службы должен принадлежать пользователю AutoDetect и иметь права `600`.

```sh
sudo autodetectctl foreign list
sudo autodetectctl foreign check example.com
sudo autodetectctl foreign check example.com SERVER_ID
```

Если SSH-сервер недоступен, российский Controller продолжает работать. Для systemd ключ и `known_hosts` должны быть доступны пользователю службы. В Compose смонтируйте их read-only и настройте права для пользователя контейнера. Резервная копия базы не включает приватные ключи.

## Mihomo / Clash

Пошаговая настройка DNS с сохранением локальных зон, rule-provider и диагностики находится в [инструкции Mihomo / Clash](../docs/MIHOMO.md). Кратко: DoH URL содержит токен в пути; provider берёт `/rules/proxy-domains.yaml`; правило `RULE-SET` ставится перед `MATCH`. Сначала проверяйте конфигурацию отдельным профилем. Не публикуйте секретный URL и не пишите DoH URI в access log.

## Старый Probe

Отдельный Probe не нужен для проверки с Controller и не зависит от SSH-узлов. Используйте его только если сознательно включаете дополнительный legacy-компонент. Оставшийся от старой установки Probe unit можно отключить после проверки, что его больше не используют другие службы.

## Секреты и резервные копии

Путь к environment-файлу проверьте через `systemctl cat autodetect`; не выводите его содержимое в общие логи. Создавайте отдельные случайные секреты, например `openssl rand -hex 32`. При смене DoH-токена обновите URL у всех клиентов. При смене overlay-токена обновите URL тестовой подписки. Храните environment-файл и приватные ключи отдельно от Git.

Для Compose-установки используйте [инструкцию по резервной копии](README.md#резервная-копия). Для systemd-установки способ резервирования БД зависит от локальной конфигурации PostgreSQL; проверьте unit и локальный доступ к базе до копирования. Не используйте `docker compose down -v` при обычном обновлении или откате: команда удаляет тома базы и правил.
