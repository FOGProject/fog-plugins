// Runs ldap/js/fog.ldap.template.js with a small fake jQuery, for
// tests/conditional-fields.test.php. It needs node, and no other package.
//
// Usage: node run-template-picker.js <script> <choice>
// It prints, as JSON, what the handler did to the fields, in order.
var fs = require('fs'),
    vm = require('vm');

var log = [],
    handler = null,
    document = {},
    templates = {
        ad: {userNameAttr: 'sAMAccountName', groupNameAttr: 'name', grpMemberAttr: 'member'}
    };
var select = {value: process.argv[3]};
var field = function(selector) {
    var id = selector.slice(1),
        out = {
            val: function(value) {
                log.push([id, 'val', value]);
                return out;
            },
            trigger: function(event) {
                log.push([id, 'trigger', event]);
                return out;
            }
        };
    return out;
};
var $ = function(target) {
    if (target === document) {
        var out = {
            off: function() {
                return out;
            },
            on: function(event, selector, callback) {
                handler = callback;
                return out;
            }
        };
        return out;
    }
    return {
        closest: function(selector) {
            return 'form' === selector ? {find: field} : {
                data: function() {
                    return templates;
                }
            };
        }
    };
};
$.each = function(list, callback) {
    list.forEach(function(value, i) {
        callback(i, value);
    });
};

vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), {jQuery: $, document: document});
handler.call(select);
process.stdout.write(JSON.stringify(log));
