import os
import re
from base64 import b64decode, b64encode
from collections import defaultdict
from copy import deepcopy
from random import randint
from time import time
from urllib.parse import quote, urljoin

from ruamel.yaml import YAML

from apis import Response, Session
from get_trial_update_url import get_short_url
from utils import (DOMAIN_SUFFIX_Tree, IP_CIDR_SegmentTree, cached,
                   clear_files, get_name, list_file_paths, re_non_empty_base64,
                   read, read_cfg, write)

github_raw_url_prefix = f"https://raw.kgithub.com/{os.getenv('GITHUB_REPOSITORY')}/{os.getenv('GITHUB_REF_NAME')}"

subconverters = [row[0] for row in read_cfg('subconverters.cfg')['default']]


def _yaml():
    yaml = YAML()
    yaml.version = (1, 1)
    yaml.width = float('inf')
    return yaml


def _get_by_any(session: Session, url, retry_400=99) -> Response:
    r = None

    def get():
        nonlocal retry_400, r
        try:
            r = session.get(url)
            if r.ok:
                return True
            if 400 <= r.status_code < 500:
                if retry_400 <= 0:
                    return True
                retry_400 -= 1
        except Exception:
            pass
        return False

    if session.host:
        if get():
            return r
    idx_map = {}
    for i in range(len(subconverters) - 1, -1, -1):
        j = randint(0, i)
        session.set_base(subconverters[idx_map.get(j, j)])
        idx_map[j] = idx_map.get(i, i)
        if get():
            return r
    return r


@cached
def _sc_config_url():
    try:
        data = Session().get(
            'https://api.github.com/repos/zsokami/ACL4SSR/git/refs/heads/main',
            headers={'Authorization': f"Bearer {os.getenv('GITHUB_TOKEN')}"}
        ).json()
        try:
            sha = data['object']['sha']
        except KeyError:
            raise Exception(data)
        return f'https://raw.githubusercontent.com/zsokami/ACL4SSR/{sha}/ACL4SSR_Online_Full_Mannix.ini'
    except Exception as e:
        raise Exception(f'_get_sc_config_url: 获取订阅转换配置链接失败: {e}')


@cached
def _base_clash_config():
    session = Session(user_agent='ClashforWindows')
    url = f"sub?target=clash&config={_sc_config_url()}&url=ss://YWVzLTEyOC1nY206YWJj@c.c:1%231"
    try:
        res = _get_by_any(session, url)
        y = _yaml()
        cfg = y.load(res.content)
        base_yaml = read('base.yaml', reader=y.load)
        group_to_provider_map = {g['name']: g['use'][0] for g in base_yaml['proxy-groups']}
        groups = base_yaml['proxy-groups'] = cfg['proxy-groups']
        for g in groups:
            if (p := group_to_provider_map.get(g['name'])):
                del g['proxies']
                g['use'] = [p]
                base_yaml['proxy-providers'].setdefault(p, None)
        rules = _remove_redundant_rules(cfg['rules'])
        return base_yaml, group_to_provider_map, rules
    except Exception as e:
        raise Exception(f'_cache_base_clash_config: 获取基本 clash 配置失败: {e}')


def _base_yaml():
    return _base_clash_config()[0]


def _group_to_provider_map():
    return _base_clash_config()[1]


def _rules():
    return _base_clash_config()[2]


def _remove_redundant_rules(rules):
    keywords = []
    domain_tree = DOMAIN_SUFFIX_Tree()
    ip_trees = defaultdict(IP_CIDR_SegmentTree)
    sets = defaultdict(set)
    i = 0
    for rule in rules:
        t, v, *_ = rule.split(',')
        if t.startswith('DOMAIN'):
            if any(w in v for w in keywords):
                continue
            if t == 'DOMAIN-KEYWORD':
                keywords.append(v)
            elif not domain_tree.add(v, t == 'DOMAIN-SUFFIX'):
                continue
        elif 'IP-CIDR' in t:
            if not ip_trees[t].add(v):
                continue
        else:
            if v in sets[t]:
                continue
            sets[t].add(v)
        rules[i] = rule
        i += 1
    del rules[i:]
    return rules


def _get_info(r: Response):
    info = r.headers.get('subscription-userinfo')
    if not info:
        return None
    try:
        return dict(kv.split('=') for kv in info.split('; ') if '=' in kv)
    except Exception:
        return None


def _looks_like_subscription(content: bytes) -> bool:
    if not content:
        return False
    s = content.strip()
    if re_non_empty_base64.fullmatch(s):
        return True
    head = s[:4096].lstrip()
    return (head.startswith(b'proxies:')
            or head.startswith(b'proxy-groups:')
            or b'\nproxies:' in s[:8192]
            or any(head.lower().startswith(p) for p in (b'vmess://', b'vless://', b'trojan://', b'ss://', b'ssr://', b'hysteria', b'tuic://', b'hy2://')))


def get(url: str, suffix=None):
    session = Session(user_agent='ClashforWindows')
    orig_url = url
    _url = '|'.join(f'{part}#{time()}' for part in url.split('|'))
    clash = b''
    base64 = b''
    clash_url = url
    base64_url = url

    # 1) try subconverters
    try:
        params = f"config={_sc_config_url()}&url={quote(_url)}"
        if suffix:
            params += '&rename=' + quote(f'$@{suffix}')
        clash_url_req = f'sub?target=clash&udp=true&scv=true&expand=false&classic=true&{params}'
        base64_url_req = f'sub?target=mixed&{params}'

        res = _get_by_any(session, clash_url_req, retry_400=1)
        if res and res.ok and (b'proxies:' in res.content or re_non_empty_base64.fullmatch(res.content.strip())):
            clash = res.content
            clash_url = urljoin(session.base, clash_url_req)
            res2 = _get_by_any(session, base64_url_req)
            if res2 and res2.ok and res2.content.strip():
                base64 = res2.content
                base64_url = urljoin(session.base, base64_url_req)
            return _get_info(res2 or res), base64, clash, base64_url, clash_url
    except Exception:
        pass

    # 2) fallback: fetch original subscription directly
    direct_url = orig_url.split('|')[0]
    _res = session.get(direct_url)
    if not _res.ok:
        raise Exception(f'({direct_url}): {_res}')
    content = _res.content.strip()
    if not _looks_like_subscription(content):
        return _get_info(_res), b'', b'', direct_url, direct_url

    info = _get_info(_res)
    is_clash = content.startswith(b'proxies:') or content.startswith(b'proxy-groups:') or b'\nproxies:' in content[:8192]
    if is_clash:
        clash = content
        try:
            b64_req = f"sub?target=mixed&url={quote(direct_url)}"
            r2 = _get_by_any(session, b64_req)
            if r2 and r2.ok and re_non_empty_base64.fullmatch(r2.content.strip()):
                base64 = r2.content
                base64_url = urljoin(session.base, b64_req)
        except Exception:
            pass
        return info, base64, clash, base64_url, direct_url
    else:
        base64 = content if re_non_empty_base64.fullmatch(content) else b64encode(content + b'\n')
        try:
            clash_req = f"sub?target=clash&udp=true&scv=true&expand=false&classic=true&url={quote(direct_url)}"
            r2 = _get_by_any(session, clash_req)
            if r2 and r2.ok and b'proxies:' in r2.content:
                clash = r2.content
                clash_url = urljoin(session.base, clash_req)
        except Exception:
            pass
        return info, base64, clash, base64_url, direct_url


def _is_real_proxy(p):
    # subconverter emits placeholder entries with server 0.0.0.0:0 when a
    # subscription is exhausted/expired; never treat those as usable nodes
    if not isinstance(p, dict) or not p.get('name'):
        return False
    if p.get('server') in ('0.0.0.0', '::', None):
        return False
    if str(p.get('port', '')) in ('0', '', 'None'):
        return False
    return True


def _parse_node_groups(y: YAML, clash, exclude: re.Pattern = None):
    cfg = y.load(clash) or {}
    g_to_p = _group_to_provider_map()
    proxies_list = cfg.get('proxies') or []
    name_to_node_map = {p['name']: p for p in proxies_list
                        if _is_real_proxy(p) and not (exclude and exclude.search(p['name']))}
    provider_map = {}
    for g in cfg.get('proxy-groups') or []:
        name, proxies = g['name'], g.get('proxies') or []
        if (
            name in g_to_p
            and g_to_p[name] not in provider_map
            and proxies
            and proxies[0] != 'DIRECT'
        ):
            proxies = [p for p in proxies if p in ('DIRECT', 'REJECT') or p in name_to_node_map]
            if proxies:
                provider_map[g_to_p[name]] = proxies
    return name_to_node_map, provider_map


def _read_and_merge_providers(y: YAML, providers_dirs, exclude: re.Pattern = None):
    name_to_node_map = {}
    provider_map = defaultdict(list)
    for providers_dir in providers_dirs or ():
        for path in list_file_paths(providers_dir):
            name = os.path.splitext(os.path.basename(path))[0]
            if not name.startswith('p_'):
                data = read(path, reader=y.load) or {}
                proxies = data.get('proxies') or []
                kvs = [(p['name'], p) for p in proxies
                       if _is_real_proxy(p) and not (exclude and exclude.search(p['name']))]
                if kvs:
                    name_to_node_map |= kvs
                    provider_map[name] += (k for k, _ in kvs)
    return name_to_node_map, provider_map


def _split_providers(provider_map: dict[str, list[str]]):
    to_order = defaultdict(lambda: 99, ((k, i) for i, k in enumerate(_base_yaml()['proxy-providers'])))

    node_to_providers = defaultdict(list)
    for k, v in sorted(provider_map.items(), key=lambda kv: to_order[kv[0]]):
        for node in v:
            node_to_providers[node].append(k)

    providers_to_nodes = defaultdict(list)
    for k, v in node_to_providers.items():
        providers_to_nodes[tuple(v)].append(k)

    provider_to_providers = defaultdict(list)
    for k in providers_to_nodes:
        for provider in k:
            provider_to_providers[provider].append(k)

    to_real_providers_kvs = []
    providers_to_name = {}
    providers_set = set()
    for k, v in provider_to_providers.items():
        v_t = tuple(v)
        if v_t not in providers_set:
            providers_set.add(v_t)
            if len(v) == 1:
                providers_to_name[v[0]] = k
            to_real_providers_kvs.append((k, v))

    real_provider_kvs = []
    for k, v in providers_to_nodes.items():
        if k not in providers_to_name:
            providers_to_name[k] = f"p_{'_'.join(k)}"
        real_provider_kvs.append((providers_to_name[k], v))

    for k, v in to_real_providers_kvs:
        for i, providers in enumerate(v):
            v[i] = providers_to_name[providers]
        v.sort(key=lambda k: to_order[k])

    to_real_providers_kvs.sort(key=lambda kv: to_order[kv[0]])
    to_real_providers = dict(to_real_providers_kvs)
    real_provider_kvs.sort(key=lambda kv: to_order[kv[0]])
    real_provider_map = dict(real_provider_kvs)

    return to_real_providers, real_provider_map


def _exclude_p_Other(to_real_providers, real_provider_map, name_to_node_map):
    if 'Other' in to_real_providers:
        excluded = []
        if 'p_Other' in to_real_providers['Other']:
            to_real_providers['Other'].remove('p_Other')
            excluded = real_provider_map['p_Other']
            del real_provider_map['p_Other']
        elif 'Other' in to_real_providers['Other'] and all('Other' not in v and k != 'Other' for k, v in to_real_providers.items()):
            del to_real_providers['Other']
            excluded = real_provider_map['Other']
            del real_provider_map['Other']
        for p in excluded:
            del name_to_node_map[p]


def _split_and_write_providers(y: YAML, providers_dir, clash=None, providers_dirs=None, exclude=None):
    if clash:
        name_to_node_map, provider_map = _parse_node_groups(y, clash, exclude)
    else:
        name_to_node_map, provider_map = _read_and_merge_providers(y, providers_dirs, exclude)
    to_real_providers, real_provider_map = _split_providers(provider_map)
    clear_files(providers_dir)
    for k, v in (provider_map | real_provider_map).items():
        write(
            f'{providers_dir}/{k}.yaml',
            lambda f: y.dump({'proxies': [name_to_node_map[name] for name in v]}, f)
        )
    _exclude_p_Other(to_real_providers, real_provider_map, name_to_node_map)
    provider_map = {k: [p for name in v for p in real_provider_map[name]] for k, v in to_real_providers.items()}
    real_providers = [*real_provider_map]
    return provider_map, to_real_providers, real_providers, name_to_node_map


def _add_proxy_providers(cfg, real_providers, providers_dir, use_short_url):
    providers = {}
    base_provider = _base_yaml()['proxy-providers']['All']
    for k in real_providers:
        provider = deepcopy(base_provider)
        if use_short_url:
            provider['url'] = get_short_url(f'{providers_dir}/{k}.yaml')
        else:
            provider['url'] = f'{github_raw_url_prefix}/{providers_dir}/{k}.yaml'
        provider['path'] = f'{providers_dir}/{k}.yaml'
        providers[k] = provider
    cfg['proxy-providers'] = providers


def _remove_redundant_groups(cfg, provider_map):
    groups = cfg['proxy-groups']
    removed_groups = set()
    i = 0
    for g in groups:
        if 'use' in g and g['use'][0] not in provider_map:
            removed_groups.add(g['name'])
        else:
            groups[i] = g
            i += 1
    del groups[i:]
    for g in groups:
        proxies = g.get('proxies')
        if proxies:
            i = 0
            for name in proxies:
                if name not in removed_groups:
                    proxies[i] = name
                    i += 1
            del proxies[i:]


def _to_real_providers(cfg, to_real_providers):
    for g in cfg['proxy-groups']:
        if 'use' in g:
            g.pop('url', None)
            g.pop('interval', None)
            g['use'] = to_real_providers[g['use'][0]]


def _to_proxies(cfg, provider_map):
    for g in cfg['proxy-groups']:
        if 'use' in g:
            g['proxies'] = provider_map[g['use'][0]]
            del g['use']


def gen_base64_and_clash_config(base64_path, clash_path, providers_dir, base64=None, base64_paths=None, clash=None, providers_dirs=None, exclude=None):
    y = _yaml()
    providers_dirs = list(providers_dirs) if providers_dirs is not None else []
    if not clash and not providers_dirs:
        # no clash data to parse; never clear existing outputs (e.g. empty/failed subscription response)
        if base64:
            return _gen_base64_config(base64_path, None, base64)
        if os.path.exists(base64_path):
            return len([line for line in read(base64_path, True).splitlines() if line.strip() and b'://' in line])
        return 0
    split_result = _split_and_write_providers(
        y, providers_dir, clash, providers_dirs, re.compile(exclude, re.I) if exclude else None)
    provider_map, to_real_providers, real_providers, name_to_node_map = split_result
    base64_node_n = _gen_base64_config(base64_path, name_to_node_map, base64, base64_paths, clear_if_empty=True)
    _gen_clash_config(y, clash_path, providers_dir, name_to_node_map, provider_map, to_real_providers, real_providers)
    if base64_node_n != len(name_to_node_map):
        print(f'base64 ({base64_node_n}) 与 clash {len(name_to_node_map)} 节点数量不一致')
    return base64_node_n


def _gen_clash_config(y, clash_path, providers_dir, name_to_node_map, provider_map, to_real_providers, real_providers):
    cfg = deepcopy(_base_yaml())
    del cfg['proxy-providers']
    _remove_redundant_groups(cfg, provider_map)
    hardcode_cfg = deepcopy(cfg)

    _to_real_providers(cfg, to_real_providers)
    _add_proxy_providers(cfg, real_providers, providers_dir, clash_path == 'trial.yaml')
    cfg['rules'] = _rules()

    _to_proxies(hardcode_cfg, provider_map)
    hardcode_cfg['proxies'] = [*name_to_node_map.values()]
    hardcode_cfg['rules'] = _rules()

    write(clash_path, lambda f: y.dump(hardcode_cfg, f))
    prefix, ext = os.path.splitext(clash_path)
    write(f'{prefix}_pp{ext}', lambda f: y.dump(cfg, f))


_URI_PREFIXES = (b'vmess://', b'vless://', b'trojan://', b'ss://', b'ssr://',
                 b'hysteria', b'tuic://', b'hy2://')


def _extract_uri_lines(content: bytes):
    if not content:
        return []
    if isinstance(content, str):
        content = content.encode()
    s = content.strip()
    if re_non_empty_base64.fullmatch(s):
        try:
            decoded = b64decode(s)
        except Exception:
            return []
        return [line.strip() for line in decoded.splitlines() if line.strip()]
    # raw uri list (possibly mixed with whitespace/labels)
    return [line.strip() for line in content.splitlines()
            if line.strip().lower().startswith(_URI_PREFIXES)]


def _node_name(line: bytes):
    try:
        return get_name(line)
    except Exception:
        return None


def _filter_uri_lines(lines, name_to_node_map, allow_fuzzy=False):
    if name_to_node_map is None:
        return lines
    exact = [line for line in lines if _node_name(line) in name_to_node_map]
    if exact and (not allow_fuzzy or len(exact) * 2 >= len(lines)):
        return exact
    if not allow_fuzzy:
        return exact
    # single-source subconverter/clash and mixed output sometimes rename nodes
    # differently; fall back to fuzzy name matching before discarding all lines
    keys = [str(k).casefold() for k in name_to_node_map]
    fuzzy = []
    for line in lines:
        name = _node_name(line)
        if not name:
            continue
        n = str(name).casefold()
        if any(n in k or k in n for k in keys):
            fuzzy.append(line)
    return fuzzy or lines


def _gen_base64_config(base64_path, name_to_node_map, base64=None, base64_paths=None, clear_if_empty=False):
    if base64_paths:
        base64s = (read(path, True) for path in base64_paths)
        allow_fuzzy = False
    else:
        base64s = [base64]
        allow_fuzzy = True
    lines = []
    for content in base64s:
        uri_lines = _extract_uri_lines(content)
        if uri_lines:
            lines.extend(_filter_uri_lines(uri_lines, name_to_node_map, allow_fuzzy))
    if lines:
        write(base64_path, b64encode(b'\n'.join(lines) + b'\n'))
    elif clear_if_empty or not os.path.exists(base64_path):
        # fresh clash data says there are no usable nodes; drop stale base64 lines
        write(base64_path, b'')
    return len(lines)
