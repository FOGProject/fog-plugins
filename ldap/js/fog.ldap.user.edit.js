(function($) {
    // The Directory Links tab this plugin injects onto the user edit
    // page. The page is loaded again after a removal, because the tab goes
    // with the last link.
    var modal = $('#ldapLinkRemoveModal');
    var confirmButton = $('#ldapLinkRemoveConfirm');

    $('.ldap-link-remove').on('click', function() {
        var button = $(this);
        // The key is linkid, or pastid for a past link.
        confirmButton.data({key: button.data('key'), id: button.data('id')});
        modal.find('.ldap-link-text').addClass('d-none')
            .filter('[data-text="' + button.data('text') + '"]').removeClass('d-none');
        modal.modal('show');
    });
    confirmButton.on('click', function() {
        var data = {removelink: 1};
        data[confirmButton.data('key')] = confirmButton.data('id');
        confirmButton.prop('disabled', true);
        $.apiCall(confirmButton.attr('method'), confirmButton.attr('action'), data, function(err) {
            confirmButton.prop('disabled', false);
            modal.modal('hide');
            if (!err) {
                // The message stays readable for a moment.
                setTimeout(function() {
                    window.location.reload();
                }, 1500);
            }
        });
    });
})(jQuery);
