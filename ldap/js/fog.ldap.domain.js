// Suggests the domain of an LDAP server from its search base, on the create page,
// the create modal and the edit page. Nothing is set until somebody clicks it.
(function($) {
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
    // Delegated, and off() first, as in fog.ldap.template.js.
    $(document)
        .off('.ldapdomain')
        .on('input.ldapdomain change.ldapdomain', '#searchDN, #domain', function() {
            offer($(this).closest('form'));
        })
        // The create modal resets its form when it opens. The fields are blank
        // only after this event.
        .on('reset.ldapdomain', 'form', function() {
            var form = $(this);
            setTimeout(function() {
                offer(form);
            }, 0);
        })
        .on('click.ldapdomain', '.ldap-domain-suggest', function() {
            $(this).closest('form').find('#domain').val($(this).data('domain')).trigger('change').trigger('focus');
        });
    $('.ldap-domain-suggest').each(function() {
        offer($(this).closest('form'));
    });
})(jQuery);
