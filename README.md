# Duckgram fix — Linux / snap
<h3>Duckgram_fix-linux (beta test) 𝐈𝐭 𝐢𝐬 𝐮𝐬𝐞𝐝 𝐚𝐬 𝐫𝐞𝐟𝐞𝐫𝐞𝐧𝐜𝐞 𝐦𝐚𝐭𝐞𝐫𝐢𝐚𝐥 𝐚𝐧𝐝 𝐢𝐬 𝐧𝐨𝐭 𝐢𝐧𝐭𝐞𝐧𝐝𝐞𝐝 𝐟𝐨𝐫 𝐠𝐞𝐧𝐞𝐫𝐚𝐥 𝐮𝐬𝐞. // Duckgram_fix-linux (бета-тестирование) Он используется в качестве справочного материала и не предназначен для общего применения.<h3/>
Linux-порт Duckgram fix. Назначение то же, что у Windows-версии: когда провайдер
блокирует IP-адреса дата-центров Telegram, программа находит доступный адрес и
прописывает его для доменов Telegram Web в `/etc/hosts`.

Прокси, VPN и файрвол не используются. Программа меняет только `/etc/hosts`
(с маркером `# duckgram`) и добавляет в профиль Firefox исключения DoH для
Telegram-доменов. Secure DNS для остальных сайтов продолжает работать.

## Что исправлено в версии 3 (`linux3`)

- Firefox больше не обходит `/etc/hosts` через DoH: Telegram-домены исключены
  из Secure DNS автоматически.
- Открывается рабочий адрес `https://web.telegram.org/k/`, а не старый
  корневой Webogram, который сейчас показывает пустую страницу.
- Поиск IP дополнительно проверяет, что выбранный адрес реально отдаёт
  страницу `/k/`, а не только проходит TLS.

> **Папка `linux3/` самодостаточна.** Для сборки snap и для запуска из исходников
> не нужны файлы из корня проекта (Windows-скрипты, `.exe`, `backup/`, `utils/`
> и т.п.). Можно скопировать/заархивировать только `linux3/`.

```text
linux3/
├── bin/
│   ├── duckgram-fix          # CLI
│   └── duckgram-fix-gui      # запуск GUI
├── duckgram/
│   ├── duckgram.py           # логика: hosts, DNS/DoH, TCP/TLS, CIDR
│   └── gui.py                # окно на Tkinter
├── lists/                    # домены, CIDR, кандидаты, кэш неудач
├── snap/gui/                 # desktop-файл и иконка
├── tests/test_duckgram.py
├── duckgram-ip.cfg           # стартовый IP
├── snapcraft.yaml
└── README.md
```

## Что перенесено

| Windows | Linux |
|---|---|
| `duckgram.bat`, меню 0–6 | `duckgram-fix` (CLI + интерактивное меню) |
| графическое окно + трей | `duckgram-fix-gui` (Tkinter) и пункт «Duckgram fix» в меню приложений |
| `duckgram-ip.cfg` | `$SNAP_DATA/duckgram-ip.cfg` (root) или `$SNAP_USER_DATA/duckgram-ip.cfg` |
| `utils/tg-hosts.ps1` | встроено в `duckgram.py` (Apply/Remove/Verify) |
| `utils/telegram-autodetect.ps1` | встроено: DNS + DoH → TCP :443 → TLS SNI |
| `utils/update-ip-candidates.ps1` | встроено: CIDR с core.telegram.org, DoH, зеркал, локальной копии |
| `backup/hosts.backup` | `$SNAP_DATA/hosts.backup` (создаётся один раз) |
| `enable-silent` / `disable-silent` | `duckgram-fix enable-silent` / `disable-silent` |

`lists/` содержит те же домены, официальные CIDR и начальный список кандидатов,
что и Windows-версия.

## Для обычного пользователя (без командной строки)

Установка snap — единственный шаг, где нужна командная строка, и её делает
администратор (одна команда, см. ниже). После установки всё делается мышью:

1. Откройте меню приложений и запустите **Duckgram fix**.
2. Нажмите большую кнопку **«Исправить Telegram»**.
3. Введите пароль администратора в системном окне (pkexec/polkit).
4. Дождитесь сообщения «Готово». Если Firefox уже был открыт, программа
   предложит перезапустить его и сама откроет `https://web.telegram.org/k/`.

В окне также есть кнопки **«Выключить»**, **«Проверить»**,
**«Обновить список IP»** и **«Справка»**. Программа сама находит рабочий IP,
записывает его в `/etc/hosts`, настраивает исключения DoH для Firefox и
проверяет TLS и реальную страницу `/k/`.

Если пункта в меню ещё нет — выйдите и войдите в сессию заново. Запустить
окно вручную можно командой `snap run duckgram-fix-gui` (это резервный
вариант, обычно не нужен).

Для системного запроса пароля нужен `pkexec`/polkit. На обычных графических
дистрибутивах он уже установлен. Если его нет, окно покажет точную команду
для ручного запуска.

## Сборка snap

Нужен Linux с установленным `snapcraft`:

```bash
sudo snap install snapcraft --classic
cd linux3
snapcraft
```

На Ubuntu 26.04 snapcraft 9 откажется собирать `core24` в destructive-режиме.
Используйте managed-сборку через LXD:

```bash
sudo snap install lxd
sudo lxd init --minimal
cd linux3
snapcraft pack --use-lxd
```

Если собираете на Ubuntu 24.04 и не хотите использовать LXD:

```bash
cd linux3
snapcraft --destructive-mode
```

На выходе будет `duckgram-fix_1.1.0_amd64.snap` (на arm64 — `arm64`).

## Установка (локально, без Snap Store)

```bash
sudo snap install ./duckgram-fix_1.1.0_amd64.snap --dangerous --classic
```

`--dangerous` означает «пакет не подписан ключом Store» — это нормально для
самостоятельной сборки. `--classic` обязателен: программа должна писать в
`/etc/hosts`, а strict-песочница этого не позволяет.

После установки в меню приложений появляется **Duckgram fix**. Пункт меню
запускает графическое окно; пароль администратора запрашивается только в
момент записи `/etc/hosts`. Это и есть основной способ использования для
обычного пользователя.

## Использование: графическое окно (обычный режим)

Запустите **Duckgram fix** из меню приложений (или `duckgram-fix-gui`).

| Кнопка | Что делает |
|---|---|
| **Исправить Telegram** | ищет рабочий адрес, пишет `/etc/hosts`, настраивает DoH Firefox, при необходимости перезапускает браузер |
| **Выключить** | убирает строки Duckgram из `/etc/hosts` и наши настройки DoH |
| **Проверить** | проверяет строки hosts, TLS, страницу `/k/` и настройку DoH |
| **Обновить список IP** | пересобирает список IP-кандидатов (root не нужен) |
| **Справка** | краткая инструкция, пути к данным и резервной копии |

Пароль запрашивается системным диалогом (`pkexec`). Внутри snap-пакета уже
есть Python, Tkinter и сертификаты, поэтому доустанавливать ничего не нужно.
DoH в Firefox настраивается автоматически: в `user.js` каждого профиля
добавляется `network.trr.excluded-domains` со списком Telegram-доменов.
После изменения профиля Firefox нужно один раз перезапустить — GUI предложит
это сделать сам.

## Использование: командная строка (для продвинутых)

CLI остаётся для серверов, скриптов и диагностики:

```bash
# полный цикл: обновить список (если нужно), найти IP, записать hosts, проверить
sudo /snap/bin/duckgram-fix auto

# по шагам
duckgram-fix update          # пересобрать список IP-кандидатов
duckgram-fix scan            # найти рабочий IP (root не нужен)
sudo /snap/bin/duckgram-fix enable
sudo /snap/bin/duckgram-fix disable

# состояние и содержимое hosts
duckgram-fix status
duckgram-fix show
duckgram-fix verify

# только настройка DoH в Firefox (без прав root)
duckgram-fix browser

# интерактивное меню
sudo /snap/bin/duckgram-fix
```

`scan` без root сохраняет `duckgram-ip.cfg` в
`~/snap/duckgram-fix/current/`, а `sudo ... enable` умеет находить этот файл
через `SUDO_USER`.

Если `sudo` не видит `/snap/bin` (бывает на Fedora/Arch), используйте полный
путь `sudo /snap/bin/duckgram-fix ...` или `sudo env PATH="$PATH" duckgram-fix ...`.

### Коды возврата

| Код | Значение |
|---|---|
| 0 | успех |
| 1 | IP не найден / сеть недоступна / прочая ошибка |
| 2 | нет конфига с IP (`enable` без `auto`/`scan`) |
| 3 | не удалось изменить `hosts` |
| 4 | нужны права root |

## Как это работает

1. **Домены.** Берутся из `lists/telegram-hosts-domains.txt`: `web.telegram.org`,
   `webk`, `weba`, `kws2/kws4`, `zws2/zws4`, `venus`, `pluto`, `aurora`, `vesta`,
   `flora` и их `-1` варианты. Меняются только эти имена.
2. **DNS.** Системный резолвер + прямые UDP-запросы к `1.1.1.1`, `1.0.0.1`,
   `8.8.8.8`, `9.9.9.9` + DNS over HTTPS (Cloudflare, Google) для
   `web.telegram.org` и остальных доменов из списка. UDP-резолвер реализован
   в самом скрипте и не зависит от `nsswitch.conf`/локального DNS.
3. **Очередь.** IP из `telegram-ip-candidates.txt`, которых нет в DNS, затем
   остальные из файла, затем новые адреса из DNS. IP из кэша неудач
   (`telegram-ip-failed.txt`) пропускаются; если кэш отсёк всё — он сбрасывается.
4. **TCP :443.** Адреса проверяются параллельно (по умолчанию 28, до 32),
   таймаут адаптивный (1.7–3 с в зависимости от размера очереди).
5. **TLS и страница.** Первый открытый IP проверяется через `ssl` с SNI
   `web.telegram.org` и `kws2.web.telegram.org`. Затем программа реально
   запрашивает `/k/` и проверяет, что это страница Telegram Web. Если
   сертификат или страница не проходят — IP отбрасывается, поиск продолжается.
   Отключить проверку сертификата можно `--insecure-tls` (не рекомендуется).
6. **Результат.** IP пишется в `duckgram-ip.cfg`, добавляется в начало списка
   кандидатов и удаляется из кэша неудач. Затем `enable`/`auto` прописывает
   `hosts`:

   ```text
   # duckgram
   149.154.167.220 web.telegram.org
   ...
   ```

7. **DoH браузера.** В каждом найденном профиле Firefox (обычный, snap и
   Flatpak) в `user.js` добавляется блок
   `network.trr.excluded-domains` со всеми Telegram-доменами. Браузер
   продолжает использовать Secure DNS для остальных сайтов, но Telegram
   резолвит через системный `/etc/hosts`. Изменение применяется при
   следующем запуске Firefox; GUI предлагает перезапустить браузер.
   Команда `browser` делает это без прав root.
8. **Отключение.** `disable` удаляет строку-маркер, старый маркер
   `# telegram-web-fix`, все строки вида `IPv4 <домен из списка>` и наш блок
   DoH из `user.js`. Остальные записи hosts и пользовательские настройки
   Firefox не трогаются. DNS-кэш сбрасывается через
   `resolvectl`/`systemd-resolve`/`nscd`, если они есть.

## Данные

Для root (обычный режим `sudo`):

```text
/var/snap/duckgram-fix/current/
├── duckgram-ip.cfg
├── hosts.backup
└── lists/
    ├── telegram-ip-candidates.txt
    ├── telegram-ip-failed.txt
    ├── telegram-cidr-official.txt
    └── telegram-hosts-domains.txt
```

Для обычного пользователя (`duckgram-fix scan/update/status` и поиск из GUI):

```text
~/snap/duckgram-fix/current/...
```

`hosts.backup` создаётся один раз — при первом применении. Это исходный hosts
до вмешательства Duckgram. GUI ищет IP от имени пользователя, а записывает
hosts через root-процесс с явной передачей найденного IP, поэтому резервная
копия лежит в root-каталоге:

```text
/var/snap/duckgram-fix/current/hosts.backup
```

## Обновление списка IP

`update` пытается по очереди:

1. `https://core.telegram.org/resources/cidr.txt` напрямую;
2. тот же URL через DoH-резолв + прямое подключение к IP (обход плохого DNS);
3. зеркала `fernvenue/telegram-cidr-list` (GitHub/GitLab/jsDelivr);
4. `disposable/cloud-ip-ranges` (GitHub/jsDelivr);
5. локальный снимок `lists/telegram-cidr-official.txt` в данных;
6. встроенный `lists/telegram-cidr-official.txt` из snap.

Из каждого CIDR берётся выборка адресов (начало, конец и равномерные смещения),
а не весь диапазон: это сотни адресов вместо миллионов. Плюс 16 заведомо
известных IP Telegram. Список сортируется по возрастанию IPv4.

## Важные ограничения

- **Нужен root** для записи в `/etc/hosts`. Сканирование и обновление списка —
  без root. В GUI пароль запрашивается системным диалогом `pkexec`; отдельный
  терминал не нужен. Если `pkexec`/polkit в системе отсутствует, GUI покажет
  команду для ручного запуска.
- **GUI требует графическую сессию** (X11/Wayland). На сервере без рабочего
  стола используйте CLI. Пакет `python3-tk` уже встроен в snap, но для запуска
  GUI из исходников нужен `python3-tk` в системе.
- **hosts не помогает против блокировки по SNI/протоколу** или если весь
  трафик Telegram завёрнут в VPN. Тогда нужен другой канал/VPN.
- **DoH в Firefox** настраивается автоматически для обычного, snap- и
  Flatpak-профиля. Если Firefox был запущен до настройки, его нужно
  перезапустить — иначе он продолжит использовать старые DNS-настройки.
- **Chrome/Chromium** тоже умеют Secure DNS. Эта версия автоматически
  настраивает Firefox; в Chrome при необходимости отключите
  «Безопасный DNS» вручную.
- **Snap-версия Firefox** видит `/etc/hosts` и поддерживается: программа
  находит профиль в `~/snap/firefox/common/.mozilla/firefox`.
- **SELinux**: запись идёт в существующий inode `/etc/hosts`, чтобы не менять
  метку `net_conf_t`. Если файл всё же защищён (immutable), `chattr -i` вручную.
- **Корпоративный TLS-инспектор**: лаунчер сначала берёт системное хранилище
  сертификатов хоста (там может быть корпоративный CA), и только потом — набор
  из snap. Если прокси подменяет сертификат, а его CA не установлен в системе,
  используйте `scan --insecure-tls` (менее безопасно).
- **systemd-resolved**: `/etc/hosts` обрабатывается nss-files, отдельный
  «сброс» ему не нужен, но кэш браузера может держать старый адрес — перезапустите
  браузер.
- **Не удаляйте snap до `disable`**: `snap remove` не трогает `/etc/hosts`.
  Сначала `sudo duckgram-fix disable`, потом `sudo snap remove duckgram-fix`.
  Если что-то пошло не так — верните `hosts.backup` вручную.

## Удаление

Сначала нажмите **«Выключить»** в окне Duckgram fix (или выполните
`sudo /snap/bin/duckgram-fix disable`), затем удалите snap:

```bash
sudo /snap/bin/duckgram-fix disable
sudo snap remove duckgram-fix
```

Проверить, что в hosts не осталось `# duckgram`:

```bash
grep -n duckgram /etc/hosts
```

## Тесты

```bash
cd linux3
python3 tests/test_duckgram.py
```

Тесты не трогают настоящий `/etc/hosts` и не ходят в сеть: используется
временный файл и временный каталог данных через переменные
`DUCKGRAM_HOSTS`, `DUCKGRAM_DATA_DIR`, `DUCKGRAM_LISTS_DIR`.

Проверка, что GUI собирается (нужен дисплей; на headless-сервере —
`xvfb-run -a`):

```bash
cd linux3
DUCKGRAM_DATA_DIR=$(mktemp -d) python3 duckgram/gui.py --self-test
```

## Переменные окружения

| Переменная | Назначение |
|---|---|
| `DUCKGRAM_HOSTS` | путь к hosts (тесты/отладка) |
| `DUCKGRAM_DATA_DIR` | каталог данных (тесты/отладка) |
| `DUCKGRAM_LISTS_DIR` | каталог со встроенными списками |
| `NO_COLOR` | отключить цвета |

## Почему classic, а не strict

Strict-снап не имеет доступа к `/etc/hosts` (интерфейса для этого нет), а вся
суть программы — правка этого файла. Поэтому используется `confinement:
classic`. Для локальной самостоятельной сборки это нормально; в публичный
Snap Store такой пакет потребовал бы ручного review. Этот snap в Store не
публикуется.
