(function($) {
    // The Directory Links tab this plugin injects onto the user edit
    // page. The page is loaded again after a removal, because the tab goes
    // with the last link.
    var modal = $('#ldapLinkRemoveModal');
    var confirmButton = $('#ldapLinkRemoveConfirm');

    $('.ldap-link-remove').on('click', function() {
        confirmButton.data('linkid', $(this).data('linkid'));
        modal.modal('show');
    });
    confirmButton.on('click', function() {
        var data = {linkid: confirmButton.data('linkid'), removelink: 1};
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
