(function($) {
    $('#ldap-create-form').wireCreateForm();

    // The display name attribute is asked for only while display names are
    // on, as on the edit page.
    var displayNameOn = $('#displayNameOn');
    function toggleDisplayNameAttr() {
        var on = displayNameOn.is(':checked');
        $('#displayNameAttr')
            .prop('required', on)
            .closest('.row')
            .toggleClass('d-none', !on);
    }
    toggleDisplayNameAttr();
    displayNameOn.on('change', toggleDisplayNameAttr);
})(jQuery);
