(function($) {
    // The Identity Provider Links tab this plugin injects onto the user edit
    // page. The page is loaded again after an answer, because the answer
    // changes both tables and other tabs of the account.
    function send(button, answer, modal) {
        var data = {linkid: button.data('linkid')};
        data[answer] = 1;
        button.prop('disabled', true);
        $.apiCall(button.attr('method'), button.attr('action'), data, function(err) {
            button.prop('disabled', false);
            if (modal) {
                modal.modal('hide');
            }
            if (!err) {
                // The message stays readable for a moment.
                setTimeout(function() {
                    window.location.reload();
                }, 1500);
            }
        });
    }

    function ask(openers, what, answer) {
        var modal = $('#oidcLink' + what + 'Modal');
        var confirmButton = $('#oidcLink' + what + 'Confirm');
        $(openers).on('click', function() {
            confirmButton.data('linkid', $(this).data('linkid'));
            modal.modal('show');
        });
        confirmButton.on('click', function() {
            send(confirmButton, answer, modal);
        });
    }

    ask('.oidc-link-approve', 'Approve', 'approvelink');
    ask('.oidc-link-unlink', 'Unlink', 'unlinkidentity');
    $('.oidc-link-dismiss').on('click', function() {
        send($(this), 'dismisslink');
    });
})(jQuery);
