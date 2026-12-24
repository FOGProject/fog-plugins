// The initial template of an LDAP server, for the create page, the create
// modal and the edit page. The table is LDAPManagement::_templates(), which the
// page puts on the wrapper of the select.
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
})(jQuery);
