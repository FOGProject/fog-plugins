// The initial template of an LDAP server and the suggestion for its domain, for
// the create page, the create modal and the edit page. The table is
// LDAPManagement::_templates(), which the page puts on the wrapper of the select.
(function($) {
    // Delegated, because the modal's form is fetched after this runs. off()
    // first: this script runs again on every in-page navigation.
    $(document)
        .off('change.ldaptemplate')
        // Only a choice fills the fields. Moving through the select must not
        // change the attributes of a stored server.
        .on('change.ldaptemplate', '[data-ldap-templates] select', function() {
            var wrapper = $(this).closest('[data-ldap-templates]'),
                form = $(this).closest('form'),
                template = wrapper.data('ldap-templates')[this.value];
            if (!template) {
                return;
            }
            $.each(['userNameAttr', 'groupNameAttr', 'grpMemberAttr'], function(i, field) {
                // A script fires no change of its own. The conditional rules
                // of the form (FOG 1.9) wait for one.
                form.find('#' + field).val(template[field]).trigger('change');
            });
        });

    // ou=people,dc=example,dc=com is example.com. The limits are the ones of
    // LDAP::set(), so that a suggestion can be saved.
    function suggested(base) {
        var domain = (String(base).match(/(?:^|,)\s*dc\s*=\s*[^,]*/gi) || []).map(function(part) {
            return part.replace(/^,?\s*dc\s*=\s*/i, '').trim();
        }).join('.').toLowerCase();
        return domain.length <= 29 && /^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(domain) ? domain : '';
    }
    function offer(form) {
        var button = form.find('.ldap-domain-suggest'),
            domain = form.find('#domain').val() ? '' : suggested(form.find('#searchDN').val() || '');
        button.toggleClass('d-none', !domain)
            .data('domain', domain)
            .text(domain ? String(button.data('text')).replace('%s', domain) : '');
    }
    $(document)
        .off('.ldapdomain')
        .on('input.ldapdomain change.ldapdomain', '#searchDN, #domain', function() {
            offer($(this).closest('form'));
        })
        .on('click.ldapdomain', '.ldap-domain-suggest', function() {
            $(this).closest('form').find('#domain').val($(this).data('domain')).trigger('change').trigger('focus');
        });
    $('.ldap-domain-suggest').each(function() {
        offer($(this).closest('form'));
    });
})(jQuery);
