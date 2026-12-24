(function($) {
    $.registerListPage({
        order: [
            [0, 'asc']
        ],
        columns: [
            {data: 'mainlink'},
            {data: 'address'},
            {data: 'port'}
        ],
        rowId: 'id',
        columnDefs: [
            {
                responsivePriority: -1,
                targets: 0
            }
        ]
    });

    // The create modal asks for the display name attribute only while display
    // names are on, as the edit page does. Checked again on each open, after
    // the list page has reset the form.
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
    $('#createnewModal').on('shown.bs.modal', toggleDisplayNameAttr);

    // The answer says which domains FOG set. The messages above the list are
    // then out of date.
    $('#ldap-set-domains').on('click', function() {
        var button = $(this).prop('disabled', true);
        $.apiCall('post', '../management/index.php?node=ldap&sub=setDomains', {}, function(err) {
            button.prop('disabled', false);
            if (!err) {
                $('#ldap-domains').remove();
            }
        });
    });
})(jQuery);
