#!/usr/bin/env python3
"""Offline tests: all installer commands run against stubs, never a cluster."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCOPE = ROOT / "networking/ok-shared"
INSTALLER = pathlib.Path(os.getenv("OK210_TEST_INSTALLER", SCOPE / "install-traefik.sh"))
NAMESPACES = {"ingress", "keycloak", "openkubes-console", "zot"}
PIN = "71685966a482dfa2c2b39fedf7ae9b1391251314f87f4d05faa84e4848b8d3c2"
SCOPE_NAME = "traefik-ingress-scope"
SUBJECT = {"kind": "ServiceAccount", "name": "traefik", "namespace": "ingress"}

STUB = '''#!/usr/bin/env python3
import json, os, pathlib, sys
cmd, *args = sys.argv
cmd = pathlib.Path(cmd).name
with open(os.environ['CALLS'], 'a') as file:
    print(json.dumps([cmd, *args]), file=file)
case = os.environ['CASE']
if cmd == 'kubectl':
    if 'api-resources' in args:
        if case == 'discovery-error': sys.exit(1)
        print('ingressroutetcps.traefik.io' if case != 'invalid-discovery' else 'unexpected')
        sys.exit(0)
    i = args.index('get')
    if '-A' in args:
        resource = args[i+1]
        row = {'metadata': {'namespace': 'outside', 'annotations': {}}, 'spec': {}}
        entries = []
        if resource == 'ingresses.networking.k8s.io':
            if case == 'outside-class': row['spec']['ingressClassName'] = 'ok-ingress'
            if case in {'outside-annotation', 'other-class'}: row['metadata']['annotations']['kubernetes.io/ingress.class'] = 'ok-ingress'
            if case == 'other-class': row['spec']['ingressClassName'] = 'other'
            if case in {'outside-class', 'outside-annotation', 'other-class'}: entries.append(row)
        if resource == 'ingressroutetcps.traefik.io' and case == 'outside-crd': entries.append(row)
        print(json.dumps({'items': None if case == 'malformed-inventory' else entries}))
        sys.exit(0)
    kind, name = args[i+1:i+3]
    if kind == 'namespace':
        if name == 'zot' and case in {'absent', 'null', 'wrong-type', 'terminating', 'extra-doc'}:
            print({'absent': '', 'null': 'null', 'wrong-type': '[]', 'terminating':
                '{"kind":"Namespace","metadata":{"name":"zot"},"status":{"phase":"Terminating"}}',
                'extra-doc': '{"kind":"Namespace","metadata":{"name":"zot"},"status":{"phase":"Active"}} {}'}[case])
        else:
            print(json.dumps({'kind':'Namespace','metadata':{'name':name},'status':{'phase':'Active'}}))
    elif kind == 'rolebinding' and 'zot' in args:
        if case == 'lookup-error': sys.exit(1)
        if case in {'foreign', 'stale', 'conflicting', 'owned', 'owner-ref', 'wrong-owner-kind',
                    'wrong-owner-ns', 'wrong-owner-name', 'wrong-manager'}:
            ns = 'elsewhere' if case == 'conflicting' else 'ingress'
            release = 'someone' if case == 'foreign' else 'traefik'
            metadata={'name':name,'labels':{'app.kubernetes.io/managed-by':'Helm'},'annotations':{
              'meta.helm.sh/release-name':release,'meta.helm.sh/release-namespace':ns}}
            if case == 'stale': metadata['deletionTimestamp']='2026-12-23T09:00:00Z'
            if case == 'owner-ref': metadata['ownerReferences']=[{'name':'someone'}]
            if case == 'wrong-manager': metadata['labels']['app.kubernetes.io/managed-by']='other'
            if case == 'wrong-owner-name': metadata['name']='different'
            metadata['namespace'] = 'ingress' if case == 'wrong-owner-ns' else 'zot'
            print(json.dumps({'kind':'Role' if case == 'wrong-owner-kind' else 'RoleBinding','metadata':metadata}))
elif cmd == 'curl':
    pathlib.Path(args[args.index('--output')+1]).touch()
    sys.exit(case == 'download-error')
elif cmd == 'sha256sum':
    sys.stdin.read()
    sys.exit(case == 'digest-mismatch')
'''


def expanded(rules):
    return {(g, r, v) for rule in rules for g in rule['apiGroups'] for r in rule['resources'] for v in rule['verbs']}


def objects(values):
    return {(x['kind'], x['metadata'].get('namespace'), x['metadata']['name']): x for x in values}


class Scope(unittest.TestCase):
    def test_values(self):
        data = yaml.safe_load((SCOPE / 'traefik-scope.yaml').read_text())
        self.assertEqual(data['rbac'], {'enabled': False, 'namespaced': False})
        for provider in ('kubernetesCRD', 'kubernetesIngress'):
            self.assertEqual(set(data['providers'][provider]['namespaces']), NAMESPACES)
        resources = objects(data['extraObjects'])
        self.assertEqual(len(resources), len(data['extraObjects']))
        cluster_role = resources['ClusterRole', None, SCOPE_NAME]
        self.assertEqual({r for _, r, _ in expanded(cluster_role['rules'])}, {'nodes', 'ingressclasses', 'namespaces'})
        self.assertEqual(len(resources), 10)
        for kind, ns in [('ClusterRoleBinding', None), *(('RoleBinding', n) for n in NAMESPACES)]:
            binding = resources[kind, ns, SCOPE_NAME]
            self.assertEqual(binding['subjects'], [SUBJECT])
            self.assertEqual(binding['roleRef'], {'apiGroup': 'rbac.authorization.k8s.io', 'kind': kind.removesuffix('Binding'), 'name': SCOPE_NAME})

    def test_pinned_chart(self):
        chart = os.getenv('OK210_TRAEFIK_CHART')
        if not chart:
            self.skipTest('Set OK210_TRAEFIK_CHART to the pinned 41.0.2 tgz to verify real Helm output')
        self.assertEqual(hashlib.sha256(pathlib.Path(chart).read_bytes()).hexdigest(), PIN)
        base_args = ['helm', 'template', 'traefik', chart, '-n', 'ingress', '--is-upgrade', '--no-hooks']
        baseline = list(yaml.safe_load_all(subprocess.check_output(base_args, text=True, timeout=20)))
        calls = self.invoke('owned')
        helm_args = next(c for c in calls if c[0] == 'helm')
        flags = [v for i, v in enumerate(helm_args) if i and helm_args[i-1] == '--set']
        scoped = list(yaml.safe_load_all(subprocess.check_output(
            base_args + ['-f', str(SCOPE / 'traefik-scope.yaml')] +
            [part for flag in flags for part in ('--set', flag)], text=True, timeout=20)))
        prior = next(x for x in baseline if x and x['kind'] == 'ClusterRole' and x['metadata']['name'] == 'traefik-ingress')
        rendered = objects([x for x in scoped if x])
        self.assertEqual({name for kind, _, name in rendered if kind == 'ClusterRole'}, {SCOPE_NAME})
        self.assertEqual({name for kind, _, name in rendered if kind == 'ClusterRoleBinding'}, {SCOPE_NAME})
        ordered_kinds = [x['kind'] for x in scoped if x]
        for kind in ('ClusterRole', 'ClusterRoleBinding', 'Role', 'RoleBinding'):
            self.assertLess(max(i for i, k in enumerate(ordered_kinds) if k == kind), ordered_kinds.index('Deployment'))
        global_rules = expanded(rendered['ClusterRole', None, SCOPE_NAME]['rules'])
        self.assertEqual({r for _, r, _ in global_rules}, {'nodes', 'ingressclasses', 'namespaces'})
        for ns in NAMESPACES:
            local_rules = expanded(rendered['Role', ns, SCOPE_NAME]['rules'])
            self.assertFalse(global_rules & local_rules)
            self.assertEqual(global_rules | local_rules, expanded(prior['rules']))
        deployment = rendered['Deployment', 'ingress', 'traefik']['spec']
        args = deployment['template']['spec']['containers'][0]['args']
        for provider in ('kubernetescrd', 'kubernetesingress'):
            self.assertIn(f'--providers.{provider}.namespaces=ingress,keycloak,openkubes-console,zot', args)
        self.assertFalse(any('disableclusterscoperesources' in arg.lower() for arg in args))
        self.assertIn('--providers.kubernetescrd.allowCrossNamespace=true', args)
        self.assertIn('--providers.kubernetesingress.ingressclass=ok-ingress', [arg.lower() for arg in args])
        ingress_class = rendered['IngressClass', None, 'ok-ingress']
        self.assertEqual(ingress_class['spec']['controller'], 'traefik.io/ingress-controller')
        self.assertEqual(ingress_class['metadata']['annotations']['ingressclass.kubernetes.io/is-default-class'], 'false')
        self.assertEqual(deployment['template']['spec']['serviceAccountName'], SUBJECT['name'])
        service = rendered['Service', 'ingress', 'traefik']['spec']
        self.assertEqual(service['type'], 'NodePort')
        self.assertEqual({p['name']: p['nodePort'] for p in service['ports']}, {'web': 30080, 'websecure': 30443})

    def invoke(self, case, succeeds=True):
        with tempfile.TemporaryDirectory() as tmp:
            temp = pathlib.Path(tmp)
            for cmd in ('kubectl', 'curl', 'sha256sum', 'helm'):
                binfile = temp / cmd
                binfile.write_text(STUB)
                binfile.chmod(0o700)
            kubeconfig = temp / 'not-a-real-kubeconfig'
            kubeconfig.write_text('fixture')
            log = temp / 'calls'
            proc = subprocess.run(['bash', str(INSTALLER), str(kubeconfig)], capture_output=True, text=True, timeout=12,
                                  env=dict(os.environ, PATH=f'{tmp}:{os.environ["PATH"]}', CASE=case, CALLS=str(log)))
            self.assertEqual(proc.returncode == 0, succeeds, proc.stderr)
            calls = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual(sum(c[0] == 'helm' for c in calls), int(succeeds), calls)
            self.assertTrue(all(c[0] != 'kubectl' or 'get' in c or 'api-resources' in c for c in calls), calls)
            return calls

    def test_refusals_before_helm(self):
        for case in ('absent', 'null', 'wrong-type', 'terminating', 'extra-doc', 'lookup-error',
                     'foreign', 'stale', 'conflicting', 'owner-ref', 'wrong-owner-kind', 'wrong-owner-ns',
                     'wrong-owner-name', 'wrong-manager', 'download-error', 'digest-mismatch', 'discovery-error',
                     'invalid-discovery', 'outside-class', 'outside-annotation', 'outside-crd', 'malformed-inventory'):
            with self.subTest(case=case):
                self.invoke(case, False)

    def test_explicit_other_class_takes_precedence_over_annotation(self):
        self.invoke('other-class')

    def test_preflight_all_objects(self):
        calls = self.invoke('owned')
        lookups = [tuple(c[c.index('get')+1:c.index('get')+3]) for c in calls if c[0] == 'kubectl' and 'get' in c]
        self.assertEqual([x for x in lookups if x[0] == 'namespace'], [('namespace', n) for n in sorted(NAMESPACES)])
        for kind in ('clusterrole', 'clusterrolebinding'):
            for name in (SCOPE_NAME, 'traefik-ingress'):
                self.assertIn((kind, name), lookups)
        for kind in ('role', 'rolebinding'):
            actual = [c[c.index('-n')+1] for c in calls if c[0] == 'kubectl' and '-n' in c and c[c.index('get')+1:c.index('get')+3] == [kind, SCOPE_NAME]]
            self.assertEqual(set(actual), NAMESPACES)
        self.assertEqual(calls[-1][:3], ['helm', 'upgrade', '--install'])

    def test_make_routes_only_ok_shared(self):
        # Keep the original non-shared recipe (including the legacy service value)
        # without evaluating repo Makefile variables or its kubeconfig prerequisites.
        body = (ROOT / 'Makefile').read_text().split('\ninstall-ingress:', 1)[1].split('\ninstall-vso:', 1)[0]
        in_branch = body.split('ifeq ($(CLUSTER),ok-shared)\n', 1)[1]
        scoped, legacy = in_branch.split('\nelse\n', 1)
        legacy = legacy.split('\nendif\n', 1)[0]
        self.assertIn('networking/ok-shared/install-traefik.sh', scoped)
        self.assertNotIn('helm repo', scoped)
        expected = r'''
@helm repo add traefik https://traefik.github.io/charts 2>/dev/null || true
@helm repo update traefik 2>/dev/null
helm upgrade --install traefik traefik/traefik \
--kubeconfig $(GUEST_KUBECONFIG) \
--namespace ingress \
--create-namespace \
--set deployment.replicas=1 \
--set service.type=NodePort \
--set ports.web.nodePort=30080 \
--set ports.websecure.nodePort=30443 \
--set ingressClass.enabled=true \
--set ingressClass.name=ok-ingress \
--set ingressClass.isDefaultClass=false \
--set providers.kubernetesIngress.ingressClass=ok-ingress \
--set providers.kubernetesCRD.allowCrossNamespace=true
'''
        self.assertEqual([line.strip() for line in legacy.strip().splitlines()], expected.strip().splitlines())


if __name__ == '__main__':
    unittest.main()
