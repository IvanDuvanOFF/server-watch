#!/usr/bin/env bash
# Установка из проверенного каталога проекта командой sudo bash install.sh.
# Файлы GeoLite2 предоставляет администратор отдельно, ключи не запрашиваются.
set -euo pipefail
umask 022

if [[ ${EUID} -ne 0 ]]; then
    printf '%s\n' 'Запустите sudo bash install.sh из проверенного каталога проекта.' >&2
    exit 1
fi
source /etc/os-release
if [[ ${ID:-} != ubuntu || ${VERSION_ID:-} != 24.04 ]]; then
    printf '%s\n' 'Установщик предназначен для Ubuntu 24.04 Noble.' >&2
    exit 1
fi
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
python3 -c 'import sys; assert sys.version_info >= (3, 12), "Требуется Python 3.12 или новее"'
if ! dpkg-query -W -f='${Status}' python3.12-venv 2>/dev/null | grep -q '^install ok installed$'; then
    apt-get update
    apt-get install -y python3.12-venv
fi

if ! getent group server-watch-read >/dev/null; then
    groupadd --system server-watch-read
fi
if ! getent passwd server-watch >/dev/null; then
    useradd --system --gid server-watch-read --groups systemd-journal \
        --home-dir /var/lib/server-watch --no-create-home --shell /usr/sbin/nologin server-watch
else
    service_entry=$(getent passwd server-watch)
    IFS=: read -r _ _ _ _ _ service_home service_shell <<< "$service_entry"
    if [[ $service_home != /var/lib/server-watch || $service_shell != /usr/sbin/nologin ]]; then
        printf '%s\n' 'Учётная запись server-watch уже существует с другими параметрами. Установка остановлена.' >&2
        exit 1
    fi
    usermod --append --groups systemd-journal server-watch
fi
install -d -o root -g root -m 0755 /opt/server-watch /usr/local/share/server-watch
install -d -o server-watch -g server-watch-read -m 2750 /var/lib/server-watch
if [[ -L /var/lib/server-watch/events.sqlite3 ]]; then
    printf '%s\n' 'Символическая ссылка вместо БД не поддерживается.' >&2
    exit 1
fi
if [[ -f /var/lib/server-watch/events.sqlite3 ]]; then
    chown server-watch:server-watch-read /var/lib/server-watch/events.sqlite3
    chmod 0640 /var/lib/server-watch/events.sqlite3
fi
if [[ ! -x /opt/server-watch/venv/bin/python ]]; then
    python3 -m venv /opt/server-watch/venv
fi
# Останавливаем только собственный сборщик перед заменой его окружения.
timer_was_active=false
if systemctl is-active --quiet server-watch.timer; then
    timer_was_active=true
    systemctl stop server-watch.timer
fi
restore_timer_on_failure() {
    if [[ $timer_was_active == true ]]; then
        systemctl start server-watch.timer || true
    fi
}
trap restore_timer_on_failure ERR
if systemctl list-unit-files server-watch.service --no-legend | grep -q '^server-watch.service'; then
    systemctl stop server-watch.service
fi
/opt/server-watch/venv/bin/python -m pip install --upgrade "$project_dir"
ln -sfn /opt/server-watch/venv/bin/server-watch /usr/local/bin/server-watch
install -o root -g root -m 0644 "$project_dir/systemd/server-watch.service" /etc/systemd/system/server-watch.service
install -o root -g root -m 0644 "$project_dir/systemd/server-watch.timer" /etc/systemd/system/server-watch.timer
if [[ -n ${SUDO_USER:-} && ${SUDO_USER} != root ]]; then
    usermod --append --groups server-watch-read "$SUDO_USER"
fi
systemctl daemon-reload
systemctl enable --now server-watch.timer
systemctl start server-watch.service
trap - ERR
printf '%s\n' \
    'Server Watch установлен. Запуск панели командой server-watch.' \
    'Для нового членства в server-watch-read может потребоваться повторный вход.' \
    'Сборщик выполняется каждую минуту. Его состояние доступно через systemctl status server-watch.timer server-watch.service.' \
    'Проверка ufw status без прав root может возвращать Unknown.' \
    'Локальные справочники размещаются в /usr/local/share/server-watch/GeoLite2-Country.mmdb и GeoLite2-ASN.mmdb.' \
    'Обновляйте справочники отдельно по условиям MaxMind. IP не передаются в сетевые сервисы.' \
    'This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com (when local GeoLite2 files are provided).' \
    'Условия и получение справочников https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/'
