# -*- coding: utf-8 -*-
"""PortFleet relay_i18n.py - bilingual runtime log messages aligned with standard v1 mapping protocol."""
import json
import os
import sys

MESSAGES = {
    'zh': {
        # Client logs
        'log_program_start': '程序启动',
        'log_connect_server': '连接服务端 {host}:{port} ...',
        'log_auth_denied': '认证失败：服务端拒绝连接（客户端ID、Token或IP不允许）',
        'log_auth_reach_denied': '认证失败：服务端控制口接入模式拒绝此IP（请在服务端将控制口接入模式改为局域网或互联网模式）',
        'log_auth_ip_denied': '认证失败：客户端IP不在服务端允许范围',
        'log_auth_fw_denied': '认证失败：被服务端防火墙拦截',
        'log_auth_busy': '服务端提示该客户端已在线（可能旧连接尚未超时释放），请稍后重试',
        'log_auth_unknown': '认证失败：服务端返回未知响应 \'{resp}\'',
        'log_auth_ok': '认证成功！连接成功',
        'log_sync_rule': '  规则: 公网端口 {port} -> {host}:{target_port}',
        'log_sync_done': '已同步规则到服务端',
        'log_connect_error': '连接异常: {error}',
        'log_reconnect_wait': '[重连] {delay} 秒后尝试重连...',
        'log_reconnect_trying': '[重连] 正在尝试重新连接...',
        'log_reconnect_ok': '[重连] 重新连接成功！',
        'log_reconnect_fail': '[重连] 重新连接失败，将继续重试...',
        'log_reconnect_cancelled': '[重连] 重连任务被取消',
        'log_reconnect_error': '[重连] 重连异常: {error}',
        'log_reconnect_auth_denied': '[重连] 认证失败：服务端拒绝连接，已停止自动重连',
        'log_reconnect_reach_denied': '[重连] 服务端控制口接入模式拒绝此IP（请检查服务端设置，将按周期继续重试）',
        'log_reconnect_ip_denied': '[重连] 客户端IP被服务端IP黑白名单拒绝（将按周期继续重试）',
        'log_reconnect_fw_denied': '[重连] 被服务端全局防火墙拦截（将按周期继续重试）',
        'log_reconnect_busy': '[重连] 服务端提示该客户端已在线（旧连接可能尚未超时释放），将在 {delay}s 后重试...',
        'log_reconnect_auth_unknown': '[重连] 认证失败：服务端返回未知响应 \'{resp}\'',
        'log_reconnect_timeout': '[重连] 连接超时 (10秒)',
        'log_reconnect_cancel': '[重连] 连接被取消',
        'log_reconnect_failed2': '[重连] 连接失败: {error}',
        'log_heartbeat_fail': '[心跳] 发送失败，连接已断开',
        'log_heartbeat_fail_detail': '[心跳] 发送失败，连接已断开 | reason={reason}, conn_id={conn_id}, last_rx={last_rx}, last_tx={last_tx}, peer={peer}, hb={hb_recent}',
        'log_heartbeat_error': '[心跳] 异常: {error}',
        'log_server_disconnected': '服务端已断开连接 | reason={reason}, conn_id={conn_id}, last_rx={last_rx}, last_tx={last_tx}, peer={peer}, hb={hb_recent}',
        'log_rule_confirmed': '[规则] 服务端确认: {msg}',
        'log_rule_denied': '[规则] 服务端拒绝: {msg}',
        'log_add_rule': '添加规则: {port} -> {host}:{target_port}',
        'log_del_rule': '删除规则: 公网端口 {port}',
        'log_stream_open': '新连接 #{stream_id} ({addr})',
        'log_stream_open_visitor': '新连接 #{stream_id} | 访客 {visitor} → 端口 {pub_port} → {addr}',
        'log_stream_open_visitor_noport': '新连接 #{stream_id} | 访客 {visitor} → {addr}',
        'log_stream_http_request': '访客请求 #{stream_id} | {visitor} → 端口 {pub_port} ({req})',
        'log_stream_http_request_noport': '访客请求 #{stream_id} | {visitor} ({req})',
        'log_stream_close': '连接 #{stream_id} 关闭',
        'log_stream_error': '[流] #{stream_id} 转发异常: {error}',
        'log_read_error': '[读取] 异常: {error}',
        'log_cleanup': '[清理] 资源已释放',
        'log_auto_reconnect': '[自动重连] 连接被动断开，启动重连',
        'log_user_disconnect': '用户手动断开',
        'log_client_disabled': '映射客户端已停用',
        'log_missing_cfg': '请先填写服务端地址、端口、客户端ID和Token',
        # Server logs
        'srv_started': '中继服务端已启动 v2.0.0.1（控制端口 {port}）',
        'srv_control_open': '控制端口 {port} 已开启（模式: {reach}）',
        'srv_stopped': '服务器已停止，端口已释放',
        'srv_error': '服务器异常: {error}',
        'srv_conn_accepted': '收到客户端连接 {ip}:{port}',
        'srv_conn_denied_reach': '控制口拒绝连接：来源 {ip} 不符合接入模式 {reach}',
        'srv_conn_denied_fw': '控制口拒绝连接：来源 {ip} 被全局防火墙拦截',
        'srv_conn_denied_ip': '客户端 {client_id} IP {ip} 不在允许范围',
        'srv_conn_denied_ip_pre': '控制口拒绝连接：来源 {ip} 不在允许范围',
        'srv_conn_rate_limited': '控制口拒绝连接：来源 {ip} 认证失败次数过多，已临时限制',
        'srv_unknown_client': '未知客户端 {client_id}（来源 {ip}）',
        'srv_token_error': '客户端 {client_id} Token 错误（来源 {ip}）',
        'srv_client_already_online': '客户端 {client_id} 已在线，拒绝重复连接 | old_conn_id={old_conn_id}, old_last_seen={old_last_seen}, old_peer={old_peer}',
        'srv_client_connected': '客户端 {client_id} 已连接 | conn_id={conn_id}, peer={ip}:{port}',
        'srv_client_offline': '客户端 {client_id} 已离线 | conn_id={conn_id}',
        'srv_client_disconnected': '客户端 {client_id} 连接断开',
        'srv_client_cleanup': '客户端 {client_id} 资源已释放',
        'srv_client_timeout': '客户端 {client_id} 心跳超时（{timeout}s），清理离线 | conn_id={conn_id}, connected_at={connected_at}, last_seen={last_seen}, last_rx_type={last_rx_type}, pkt_count={pkt_count}, hb_count={hb_count}, peer={peer}',
        'srv_rule_added': '公网端口 {port} -> {host}:{target_port}',
        'srv_rule_removed': '移除规则: 公网端口 {port}',
        'srv_listener_started': '端口 {port} 已开启（{proto}, 模式: {reach}）',
        'srv_listener_error': '监听端口 {port} 失败: {error}',
        'srv_rule_port_denied': '端口 {port} 不在允许范围',
        'srv_visitor': '{ip}:{port} -> 端口 {public_port}（目标 {target}）',
        'srv_http_request': '{ip} {method} {host}{path}',
        'srv_visitor_denied_reach': '访客 {ip} 不符合端口 {port} 接入模式 {reach}',
        'srv_visitor_denied_ip': '访客 {ip} 不在允许范围 -> 端口 {port}',
        'srv_visitor_denied_fw': '访客 {ip} 被全局防火墙拦截 -> 端口 {port}',
        'srv_visitor_denied_resolved_ip': '访客 {ip} 不在允许范围 -> 端口 {port}',
        'srv_client_add_rule': '客户端 {client_id} 添加规则: 端口 {port}',
        'srv_client_delete_rule': '客户端 {client_id} 删除规则: 端口 {port}',
        'srv_client_kicked': '已断开客户端 {client_id}（{reason}）',
        'srv_client_error': '处理客户端 {client_id} 异常: {error}',
    },
    'en': {
        # Client logs
        'log_program_start': 'Program started',
        'log_connect_server': 'Connecting to server {host}:{port}...',
        'log_auth_denied': 'Auth failed: Server rejected (invalid Client ID, Token, or IP)',
        'log_auth_reach_denied': 'Auth failed: Server control port reach_mode denied this IP (switch server control reach_mode to LAN or Internet)',
        'log_auth_ip_denied': 'Auth failed: Client IP not allowed by server IP list',
        'log_auth_fw_denied': 'Auth failed: Blocked by server firewall',
        'log_auth_busy': 'Client is already online on server (old session may still be expiring), try again later',
        'log_auth_unknown': 'Auth failed: Unknown response \'{resp}\'',
        'log_auth_ok': 'Auth successful! Connected',
        'log_sync_rule': '  Rule: Public port {port} -> {host}:{target_port}',
        'log_sync_done': 'Rules synced to server',
        'log_connect_error': 'Connection error: {error}',
        'log_reconnect_wait': '[Reconnect] Reconnecting in {delay}s...',
        'log_reconnect_trying': '[Reconnect] Trying to reconnect...',
        'log_reconnect_ok': '[Reconnect] Reconnected successfully!',
        'log_reconnect_fail': '[Reconnect] Reconnect failed, will retry...',
        'log_reconnect_cancelled': '[Reconnect] Reconnect task cancelled',
        'log_reconnect_error': '[Reconnect] Error: {error}',
        'log_reconnect_auth_denied': '[Reconnect] Auth failed: Server rejected, stopped auto-reconnect',
        'log_reconnect_reach_denied': '[Reconnect] Server control port reach_mode denied this IP (check server settings, will retry periodically)',
        'log_reconnect_ip_denied': '[Reconnect] Client IP blocked by server IP list (will retry periodically)',
        'log_reconnect_fw_denied': '[Reconnect] Blocked by server firewall (will retry periodically)',
        'log_reconnect_busy': '[Reconnect] Client already online on server (old session expiring), retrying in {delay}s...',
        'log_reconnect_auth_unknown': '[Reconnect] Auth failed: Unknown response \'{resp}\'',
        'log_reconnect_timeout': '[Reconnect] Connection timeout (10s)',
        'log_reconnect_cancel': '[Reconnect] Connection cancelled',
        'log_reconnect_failed2': '[Reconnect] Connection failed: {error}',
        'log_heartbeat_fail': '[Heartbeat] Send failed, disconnected',
        'log_heartbeat_fail_detail': '[Heartbeat] Send failed, disconnected | reason={reason}, conn_id={conn_id}, last_rx={last_rx}, last_tx={last_tx}, peer={peer}, hb={hb_recent}',
        'log_heartbeat_error': '[Heartbeat] Error: {error}',
        'log_server_disconnected': 'Server disconnected | reason={reason}, conn_id={conn_id}, last_rx={last_rx}, last_tx={last_tx}, peer={peer}, hb={hb_recent}',
        'log_rule_confirmed': '[Rule] Server confirmed: {msg}',
        'log_rule_denied': '[Rule] Server denied: {msg}',
        'log_add_rule': 'Add rule: {port} -> {host}:{target_port}',
        'log_del_rule': 'Delete rule: Public port {port}',
        'log_stream_open': 'New connection #{stream_id} ({addr})',
        'log_stream_open_visitor': 'New connection #{stream_id} | visitor {visitor} -> port {pub_port} -> {addr}',
        'log_stream_open_visitor_noport': 'New connection #{stream_id} | visitor {visitor} -> {addr}',
        'log_stream_http_request': 'Visitor request #{stream_id} | {visitor} -> port {pub_port} ({req})',
        'log_stream_http_request_noport': 'Visitor request #{stream_id} | {visitor} ({req})',
        'log_stream_close': 'Connection #{stream_id} closed',
        'log_stream_error': '[Stream] #{stream_id} forward error: {error}',
        'log_read_error': '[Read] Error: {error}',
        'log_cleanup': '[Cleanup] Resources released',
        'log_auto_reconnect': '[Auto-reconnect] Passive disconnect, starting reconnect',
        'log_user_disconnect': 'User disconnected',
        'log_client_disabled': 'Mapping client disabled',
        'log_missing_cfg': 'Please fill server host, port, client ID and token first',
        # Server logs
        'srv_started': 'Relay server started v2.0.0.1 (control port {port})',
        'srv_control_open': 'Control port {port} opened (reach_mode={reach})',
        'srv_stopped': 'Server stopped, ports released',
        'srv_error': 'Server error: {error}',
        'srv_conn_accepted': 'Accepted connection from {ip}:{port}',
        'srv_conn_denied_reach': 'Control connection denied: source {ip} does not match reach_mode={reach}',
        'srv_conn_denied_fw': 'Control connection denied: source {ip} blocked by firewall',
        'srv_conn_denied_ip': 'Client {client_id} IP {ip} not allowed',
        'srv_conn_denied_ip_pre': 'Control connection denied: source {ip} not allowed',
        'srv_conn_rate_limited': 'Control connection denied: too many auth failures from {ip}',
        'srv_unknown_client': 'Unknown client {client_id} (from {ip})',
        'srv_token_error': 'Client {client_id} token error (from {ip})',
        'srv_client_already_online': 'Client {client_id} already online, connection rejected | old_conn_id={old_conn_id}, old_last_seen={old_last_seen}, old_peer={old_peer}',
        'srv_client_connected': 'Client {client_id} connected | conn_id={conn_id}, peer={ip}:{port}',
        'srv_client_offline': 'Client {client_id} offline | conn_id={conn_id}',
        'srv_client_disconnected': 'Client {client_id} disconnected',
        'srv_client_cleanup': 'Client {client_id} resources released',
        'srv_client_timeout': 'Client {client_id} heartbeat timeout ({timeout}s), session cleared | conn_id={conn_id}, connected_at={connected_at}, last_seen={last_seen}, last_rx_type={last_rx_type}, pkt_count={pkt_count}, hb_count={hb_count}, peer={peer}',
        'srv_rule_added': 'Public port {port} -> {host}:{target_port}',
        'srv_rule_removed': 'Removed rule: public port {port}',
        'srv_listener_started': 'Port {port} opened ({proto}, reach_mode={reach})',
        'srv_listener_error': 'Listen port {port} failed: {error}',
        'srv_rule_port_denied': 'Port {port} not in allowed range',
        'srv_visitor': '{ip}:{port} -> port {public_port} (target {target})',
        'srv_http_request': '{ip} {method} {host}{path}',
        'srv_visitor_denied_reach': 'Visitor {ip} denied by port {port} reach_mode={reach}',
        'srv_visitor_denied_ip': 'Visitor {ip} not allowed -> port {port}',
        'srv_visitor_denied_fw': 'Visitor {ip} blocked by firewall -> port {port}',
        'srv_visitor_denied_resolved_ip': 'Visitor {ip} not allowed -> port {port}',
        'srv_client_add_rule': 'Client {client_id} added rule: port {port}',
        'srv_client_delete_rule': 'Client {client_id} deleted rule: port {port}',
        'srv_client_kicked': 'Client {client_id} disconnected ({reason})',
        'srv_client_error': 'Handle client {client_id} error: {error}',
    },
}


def get_lang(cfg=None):
    try:
        if isinstance(cfg, dict) and cfg.get('ui_lang') in ('zh', 'en'):
            return cfg['ui_lang']
        app_dir = os.environ.get('PF_APP_DIR') or (os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__)))
        p = os.path.join(app_dir, 'src' if os.environ.get('PF_APP_DIR') or getattr(sys, 'frozen', False) else '', 'config.json')
        if os.path.exists(p):
            lang = json.load(open(p, 'r', encoding='utf-8')).get('ui_lang')
            if lang in ('zh', 'en'):
                return lang
    except Exception:
        pass
    return 'zh'


def tr(key, cfg=None, **kwargs):
    lang = get_lang(cfg)
    table = MESSAGES.get(lang, MESSAGES['zh'])
    text = table.get(key) or MESSAGES['zh'].get(key) or key
    if kwargs:
        try:
            return text.format(**kwargs)
        except Exception:
            return text
    return text
