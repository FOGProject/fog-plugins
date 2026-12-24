(function($) {
    $('#ldap-create-form').wireCreateForm();

    // The display name attribute is asked for only while display names are
    // on, as on the edit page.
    var displayNameOn = $('#displayNameOn');
    function toggleDisplayNameAttr() {
        // FOG 1.9 has the shared rule, and the rule owns this row.
        if (window.FogConditionalFields) {
            return;
        }
        var on = displayNameOn.is(':checked');
        $('#displayNameAttr')
            .prop('required', on)
            .closest('.row')
            .toggleClass('d-none', !on);
    }
    toggleDisplayNameAttr();
    displayNameOn.on('change', toggleDisplayNameAttr);
})(jQuery);
