#!/usr/bin/env bash
# Sourced by server-guard.sh. Time changes are separate from network backups.
time_sync_state() {
 local value
 value=$(os timedatectl show -p NTP --value) || die 'Cannot read NTP state / 无法读取自动校时状态'
 [[ $value == yes || $value == no ]] || die 'Unknown NTP state / 自动校时状态未知'
 TIME_NTP=$value
 value=$(os timedatectl show -p NTPSynchronized --value) || die 'Cannot read clock state / 无法读取时钟同步状态'
 [[ $value == yes || $value == no ]] || die 'Unknown clock state / 时钟同步状态未知'
 TIME_SYNCED=$value
}
time_sync_active_provider() {
 local service
 TIME_PROVIDER=none
 for service in systemd-timesyncd chrony chronyd ntp ntpd; do
  if os systemctl is-active --quiet "$service"; then
   [[ $TIME_PROVIDER == none ]] || die 'Multiple time services are active / 多个时间服务同时运行'
   TIME_PROVIDER=$service
  fi
 done
}
time_sync_report() {
 time_sync_state
 time_sync_active_provider
 TIME_ENABLED=no
 if [[ $TIME_PROVIDER != none ]] && os systemctl is-enabled --quiet "$TIME_PROVIDER"; then TIME_ENABLED=yes; fi
 printf 'NTP=%s NTPSynchronized=%s provider=%s autostart=%s\n' "$TIME_NTP" "$TIME_SYNCED" "$TIME_PROVIDER" "$TIME_ENABLED"
 if [[ $TIME_NTP == yes && $TIME_SYNCED == yes && $TIME_PROVIDER != none && $TIME_ENABLED == yes ]]; then
  say 'Clock synchronized.' '系统时钟已同步。' success
  return 0
 fi
 say 'Clock is not synchronized; inspect or run time repair.' '系统时钟未同步；请检查或执行时间修复。' warning
 return 1
}
time_sync_select_provider() {
 local service load
 time_sync_active_provider
 case $TIME_PROVIDER in
  ntp|ntpd) die 'An unsupported NTP service is active; inspect it manually / 现有 NTP 服务正在运行，请人工检查，未改动';;
  systemd-timesyncd|chrony|chronyd) TIME_SERVICE=$TIME_PROVIDER; return;;
 esac
 for service in systemd-timesyncd chrony chronyd ntp ntpd; do
  load=$(os systemctl show -p LoadState --value "$service") || die 'Cannot inspect time services / 无法检查时间服务'
  case $load in
   loaded)
    case $service in
     ntp|ntpd) die 'An existing NTP service was found; inspect it manually / 检测到现有 NTP 服务，请人工检查，未改动';;
     *) TIME_SERVICE=$service; return;;
    esac;;
   not-found) :;;
   *) die 'Unknown time service state / 时间服务状态未知';;
  esac
 done
 if [[ $FAMILY == debian ]]; then TIME_SERVICE=systemd-timesyncd; else TIME_SERVICE=chronyd; fi
}
time_sync_repair() {
 platform
 time_sync_state
 time_sync_active_provider
 TIME_ENABLED=no
 if [[ $TIME_PROVIDER != none ]] && os systemctl is-enabled --quiet "$TIME_PROVIDER"; then TIME_ENABLED=yes; fi
 if [[ $TIME_NTP == yes && $TIME_SYNCED == yes && $TIME_PROVIDER != none && $TIME_ENABLED == yes ]]; then
  say 'Clock already synchronized; no changes needed.' '系统时钟已同步，无需修改。' success
  return 0
 fi
 time_sync_select_provider
 local load package was_active=0 i
 load=$(os systemctl show -p LoadState --value "$TIME_SERVICE") || die 'Cannot inspect time service / 无法检查时间服务'
 [[ $load == loaded || $load == not-found ]] || die 'Unknown time service state / 时间服务状态未知'
 if [[ $MODE == plan || $DRY == 1 ]]; then
  printf 'NTP=%s NTPSynchronized=%s provider=%s load=%s\n' "$TIME_NTP" "$TIME_SYNCED" "$TIME_SERVICE" "$load"
  say 'Plan: install the time service if missing, enable automatic sync, then verify it.' '预览：如缺少时间服务则安装，启用自动校时，随后验证同步状态。'
  return 0
 fi
 [[ $APPLY == 1 ]] || die 'time repair requires --apply / 时间修复需要 --apply'
 if [[ $load == not-found ]]; then
  if [[ $FAMILY == debian ]]; then
   package=systemd-timesyncd
   os apt-get update || die 'Package index update failed / 软件源更新失败'
   DEBIAN_FRONTEND=noninteractive os apt-get -y install "$package" || die 'Time service installation failed / 时间服务安装失败'
  else
   package=chrony
   os dnf -y install "$package" || die 'Time service installation failed / 时间服务安装失败'
  fi
 fi
 if [[ $TIME_SYNCED == no ]] && os systemctl is-active --quiet "$TIME_SERVICE"; then was_active=1; fi
 os timedatectl set-ntp true || die 'Cannot enable NTP / 无法启用自动校时'
 os systemctl enable --now "$TIME_SERVICE" || die 'Cannot enable time service / 无法启用时间服务'
 if ((was_active)); then os systemctl restart "$TIME_SERVICE" || die 'Cannot restart time service / 无法重启时间服务'; fi
 if ! os systemctl is-active --quiet "$TIME_SERVICE"; then die 'Time service did not start / 时间服务未启动'; fi
 for ((i=0; i<30; i++)); do
  time_sync_state
  if [[ $TIME_NTP == yes && $TIME_SYNCED == yes ]]; then
   time_sync_report
   return 0
  fi
  sleep 2
 done
 time_sync_report || true
 die 'Clock did not synchronize within 60 seconds / 60秒内未完成校时，请检查NTP网络'
}
