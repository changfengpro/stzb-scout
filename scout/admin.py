"""Private loopback management adapter; never expose it through the public proxy."""
import hmac

from .notifications import validate_endpoint


def handle(handler, route):
    runtime = handler.runtime
    if route != 'internal/admin':
        return False
    supplied = handler.headers.get('Authorization', '')
    expected = 'Bearer ' + runtime.admin_secret
    if (handler.client_address[0] not in ('127.0.0.1', '::1') or not runtime.admin_secret
            or not hmac.compare_digest(supplied, expected)):
        handler.response(403, {'error': '管理认证失败'})
        return True
    if handler.command == 'GET':
        items = []
        for row in runtime.store.admin_accounts():
            row['configured'] = bool(row.pop('endpoint'))
            items.append(row)
        handler.response(200, {'items': items, 'public_url': runtime.public_url,
            'gateway': {'configured': bool(runtime.gateway_host and runtime.gateway_tls and runtime.networks),
                        'host': runtime.gateway_host, 'port': runtime.gateway_port,
                        'allowed_destinations': list(runtime.networks)}})
        return True
    if handler.command != 'POST':
        handler.response(405, {'error': '不支持的方法'})
        return True
    data = handler.body()
    action, account_id = data.get('action'), data.get('account_id')
    if action == 'create':
        account_id, invite = runtime.store.create_account(data.get('name'))
        result = {'account_id': account_id, 'setup_url': runtime.public_url + '#invite=' + invite}
    else:
        row = next((r for r in runtime.store.admin_accounts() if r['id'] == account_id), None)
        if row is None:
            handler.response(404, {'error': '账号不存在'})
            return True
        result = {'ok': True}
        if action == 'invite':
            result['setup_url'] = runtime.public_url + '#invite=' + runtime.store.renew_invite(account_id)
        elif action == 'disable':
            runtime.store.disable(account_id)
            if runtime.gateway:
                runtime.gateway.revoke(account_id)
        elif action == 'enable':
            runtime.store.admin_enable(account_id)
        elif action == 'rotate':
            result['connection'] = runtime.rotate(account_id)
        elif action == 'delete':
            if data.get('confirmation') != account_id:
                handler.response(400, {'error': '删除确认与账号不匹配'})
                return True
            runtime.delete_account(account_id)
        elif action == 'notification':
            provider, enabled = data.get('provider'), data.get('enabled')
            endpoint = data.get('endpoint', '')
            if provider not in ('none', 'bark', 'ntfy') or type(enabled) is not bool or not isinstance(endpoint, str):
                raise ValueError('通知配置格式无效')
            if not endpoint.strip() and provider == row['provider']:
                endpoint = row['endpoint']
            endpoint = validate_endpoint(provider, endpoint, runtime.trusted_push_hosts)
            runtime.store.admin_notification(account_id, provider, endpoint, enabled and provider != 'none')
        elif action == 'test':
            try:
                runtime.notifier.deliver(account_id, '率土斥候 · 管理台测试', '云端推送测试。手机横幅受系统权限及游戏模式控制。')
            except ValueError as error:
                handler.response(502, {'ok': False, 'error': str(error)})
                return True
        else:
            raise ValueError('未知管理操作')
    handler.response(200, result)
    return True
