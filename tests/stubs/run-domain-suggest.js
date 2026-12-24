// A form with a search base, a domain and the button, and as much of jQuery as
// ldap/js/fog.ldap.domain.js uses. Prints [button text, domain] for each step.
const vm = require('vm'), fs = require('fs');
const value = {'#searchDN': 'ou=people,dc=example1,dc=com', '#domain': ''};
const button = {hidden: true, text: '', data: {text: 'Use %s, from the search base'}};
const handlers = [], timers = [], documentNode = {}, steps = {};
const fire = (event, selector) => handlers
    .filter(h => h.events.includes(event) && h.selector.split(', ').includes(selector))
    .forEach(h => h.run.call(selector));
function $(node) {
    const $el = {
        closest: () => $('form'),
        find: selector => $(selector),
        val: v => v === undefined ? value[node] : (value[node] = v, $el),
        data: (k, v) => v === undefined ? button.data[k] : (button.data[k] = v, $el),
        text: v => (button.text = v, $el),
        toggleClass: (name, on) => (button.hidden = on, $el),
        trigger: event => (fire(event, node), $el),
        each: run => (run.call(node), $el),
        off: () => $el,
        on: (events, selector, run) => (handlers.push({events: events.split(' ').map(e => e.split('.')[0]), selector, run}), $el)
    };
    return $el;
}
const step = name => {
    timers.splice(0).forEach(run => run());
    steps[name] = [button.hidden ? '' : button.text, value['#domain']];
};
vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), {jQuery: $, document: documentNode, setTimeout: run => timers.push(run)});
step('load');
fire('click', '.ldap-domain-suggest');
step('click');
value['#domain'] = 'mine.org';
value['#searchDN'] = 'dc=other,dc=org';
fire('input', '#searchDN');
step('typed domain, new base');
value['#domain'] = '';
fire('input', '#domain');
step('domain cleared');
fire('reset', 'form');
value['#searchDN'] = value['#domain'] = '';
step('form reset');
console.log(JSON.stringify(steps));
