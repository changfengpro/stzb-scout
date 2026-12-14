"""Cloud entry point and local-admin account provisioning."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import signal
import ssl
import threading

from .gateway import Gateway
from .http import serve
from .runtime import Runtime
from .store import Store
from .websocket import accept as websocket_accept


def write_invite(path, account_id, invite, public_url):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # O_EXCL prevents accidentally replacing another account's invitation.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
        json.dump({'account_id': account_id, 'setup_url': public_url.rstrip('/') + '/#invite=' + invite,
                   'expires_in_hours': 72, 'warning': '一次性登录邀请，请勿公开。'}, output, ensure_ascii=False, indent=2)
    print(f'邀请已写入：{path.resolve()}（包含密钥，请私下交付）')


def main():
    parser = argparse.ArgumentParser(prog='stzb-scout')
    parser.add_argument('--data-dir', default=os.environ.get('SCOUT_DATA_DIR', 'data'))
    parser.add_argument('--public-url', default=os.environ.get('SCOUT_PUBLIC_URL', 'http://127.0.0.1:8788/'))
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('create-account', help='创建账号及一次性邀请，不打印密钥')
    create.add_argument('--name', required=True)
    create.add_argument('--output', required=True)
    reinvite = commands.add_parser('reinvite', help='为已有账号生成新邀请')
    reinvite.add_argument('--account', required=True)
    reinvite.add_argument('--output', required=True)
    disable = commands.add_parser('disable-account', help='停用账号与线路')
    disable.add_argument('--account', required=True)
    commands.add_parser('list-accounts', help='列出账号 ID 和显示名，不含密钥')
    run = commands.add_parser('serve', help='运行网页、识别、通知和可选 TLS 游戏入口')
    run.add_argument('--host', default=os.environ.get('SCOUT_HTTP_HOST', '127.0.0.1'))
    run.add_argument('--port', type=int, default=int(os.environ.get('SCOUT_HTTP_PORT', '8788')))
    args = parser.parse_args()
    if args.command != 'serve':
        store = Store(Path(args.data_dir) / 'accounts.db')
        try:
            if args.command == 'create-account':
                if Path(args.output).exists():
                    parser.error('邀请输出文件已存在，请使用新文件名')
                account_id, invite = store.create_account(args.name)
                write_invite(args.output, account_id, invite, args.public_url)
            elif args.command == 'reinvite':
                if Path(args.output).exists():
                    parser.error('邀请输出文件已存在，请使用新文件名')
                write_invite(args.output, args.account, store.renew_invite(args.account), args.public_url)
            elif args.command == 'disable-account':
                store.disable(args.account)
                print('账号已停用；已有游戏连接最迟在 2 秒内关闭。')
            else:
                for account in store.accounts():
                    print(account['id'], account['display_name'])
        finally:
            store.close()
        return
    networks = tuple(filter(None, (n.strip() for n in os.environ.get('SCOUT_GAME_NETWORKS', '').split(','))))
    cert, key = os.environ.get('SCOUT_TLS_CERT', ''), os.environ.get('SCOUT_TLS_KEY', '')
    public_host = os.environ.get('SCOUT_GATEWAY_HOST', '')
    gateway_port = int(os.environ.get('SCOUT_GATEWAY_PORT', '9443'))
    if any((cert, key, public_host, networks)) and not all((cert, key, public_host, networks)):
        parser.error('开启手机线路需要同时配置 TLS 证书、私钥、公网域名与游戏服务器白名单')
    if all((cert, key, public_host, networks)) and not args.public_url.startswith('https://'):
        parser.error('手机线路的战情公开地址必须使用 HTTPS')
    if args.host not in ('127.0.0.1', '::1'):
        parser.error('网页仅允许监听回环地址，公网 HTTPS 必须通过反向代理')
    runtime = Runtime(args.data_dir, args.public_url, public_host, gateway_port, bool(cert and key), networks,
                      tuple(filter(None, os.environ.get('SCOUT_PUSH_HOSTS', '').split(','))))
    runtime.trusted_proxies = tuple(filter(None, os.environ.get('SCOUT_TRUSTED_PROXIES', '').split(',')))
    runtime.admin_secret = os.environ.get('SCOUT_ADMIN_SECRET', '')
    runtime.websocket_path = os.environ.get('SCOUT_WEBSOCKET_PATH', '')
    if runtime.websocket_path and runtime.websocket_path != '/scout/gateway':
        parser.error('WebSocket 入口需使用 /scout/gateway')
    server = serve(runtime, args.host, args.port)
    http_thread = threading.Thread(target=server.serve_forever, name='http', daemon=True)
    stopped, gateway_started = threading.Event(), threading.Event()
    gateway_state = {}
    gateway_thread = None
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        runtime.gateway = Gateway(runtime, networks)

        def gateway_main():
            async def run_gateway():
                gateway_state['loop'] = asyncio.get_running_loop()
                gateway_state['stop'] = asyncio.Event()
                try:
                    if runtime.websocket_path:
                        listener = await asyncio.start_server(
                            lambda reader, writer: websocket_accept(reader, writer, runtime.gateway, runtime.websocket_path),
                            '127.0.0.1', int(os.environ.get('SCOUT_WEBSOCKET_PORT', '9444')), limit=8192)
                    else:
                        listener = await asyncio.start_server(runtime.gateway.handle,
                            os.environ.get('SCOUT_GATEWAY_BIND', '0.0.0.0'), gateway_port,
                            ssl=context, ssl_handshake_timeout=10, limit=65536)
                except OSError as error:
                    gateway_state['error'] = error
                    gateway_started.set()
                    return
                gateway_started.set()
                async with listener:
                    await gateway_state['stop'].wait()
            asyncio.run(run_gateway())
        gateway_thread = threading.Thread(target=gateway_main, name='game-tls', daemon=True)
        gateway_thread.start()
        if not gateway_started.wait(10) or gateway_state.get('error'):
            runtime.shutdown()
            server.server_close()
            parser.error('TLS 游戏入口启动失败，请检查端口和证书配置')
    runtime.start_notifications()
    http_thread.start()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stopped.set())
    print(f'Scout ready: HTTP {args.host}:{args.port}; game TLS {"enabled" if cert else "not configured"}', flush=True)
    try:
        stopped.wait()
    finally:
        server.shutdown()
        server.server_close()
        http_thread.join(5)
        if gateway_thread:
            gateway_state['loop'].call_soon_threadsafe(gateway_state['stop'].set)
            gateway_thread.join(5)
        runtime.shutdown()


if __name__ == '__main__':
    main()
