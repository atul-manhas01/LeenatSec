'''One command to start everything: FastAPI backend + Streamlit dashboard + live-inference loop.
Usage:  python run_all.py [--no-live] [--interval 1.0] [--attack-ratio 0.25]     (Ctrl+C stops everything)'''
import argparse
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

import requests

from ips import config

ROOT = Path(__file__).resolve().parent
DASHBOARD_PORT = 8501


def wait_for_api(base_url, seconds=90):
    # poll /health until the API answers (loading the model takes a few seconds)
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if requests.get(base_url + '/health', timeout=2).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(1)
    return False


def main():
    parser = argparse.ArgumentParser(description='Start LeenatSec')
    parser.add_argument('--no-live', action='store_true', help='do not start the simulated traffic loop')
    parser.add_argument('--interval', default='1.0', help='seconds between simulated flows')
    parser.add_argument('--attack-ratio', default='0.25', help='share of attack flows (0 to 0.9)')
    args = parser.parse_args()

    if not (config.ARTIFACT_DIR / 'ips_model.json').exists():
        sys.exit(f'Model files not found in {config.ARTIFACT_DIR}. Unzip ips_artifacts.zip from Colab first (Phase 3).')

    env = os.environ.copy()
    children = []
    try:
        print(f'IPS_DRY_RUN = {config.DRY_RUN}   (true means nothing real is blocked)')
        api = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'main:app',
                                '--host', config.API_HOST, '--port', str(config.API_PORT)], cwd=ROOT, env=env)
        children.append(('api', api))
        probe_host = '127.0.0.1' if config.API_HOST in ('0.0.0.0', '::') else config.API_HOST
        base = f'http://{probe_host}:{config.API_PORT}'
        if not wait_for_api(base):
            raise RuntimeError('the API did not become healthy in time; read the messages above')
        print('API is up at', base)

        dashboard = subprocess.Popen([sys.executable, '-m', 'streamlit', 'run', 'app.py',
                                      '--server.port', str(DASHBOARD_PORT), '--server.headless', 'true',
                                      '--browser.gatherUsageStats', 'false'], cwd=ROOT, env=env)
        children.append(('dashboard', dashboard))
        time.sleep(4)
        webbrowser.open(f'http://localhost:{DASHBOARD_PORT}')

        if not args.no_live:
            live = subprocess.Popen([sys.executable, 'live_loop.py', '--interval', args.interval,
                                     '--attack-ratio', args.attack_ratio], cwd=ROOT, env=env)
            children.append(('live loop', live))

        print('Everything is running. Press Ctrl+C to stop.')
        while True:
            for name, proc in children:
                if proc.poll() is not None:
                    raise RuntimeError(f'{name} stopped unexpectedly (exit code {proc.returncode})')
            time.sleep(1)
    except KeyboardInterrupt:
        print('Stopping...')
    except RuntimeError as exc:
        print('ERROR:', exc)
    finally:
        for name, proc in reversed(children):
            if proc.poll() is None:
                proc.terminate()
        for name, proc in children:
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == '__main__':
    main()