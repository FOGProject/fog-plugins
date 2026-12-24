$(function() {
    // ---------------------------------------------------------------
    // GENERAL TAB
    var nodeSelector = $('#storagenode'),
        groupSelector = $('#storagegroup');

    $.registerGeneralTab({
        nameInputSel: '#location',
        formSel: '#location-general-form'
    });
    // Sets the group selector for the selected node. A value that a script
    // sets gets a change too, so that select2 and the conditional rules
    // follow. That change has the argument true, and it starts no request.
    nodeSelector.on('change', function(e, fromScript) {
        var nodeID = this.value;
        if (fromScript || !nodeID) {
            return;
        }
        Pace.ignore(function() {
            $.ajax({
                url: '../management/index.php?node=location&sub=getStoragenode',
                data: {
                    nodeID: nodeID
                },
                dataType: 'json',
                type: 'post',
                success: function(data, textStatus, jqXHR) {
                    // A later choice of node wins over this answer.
                    if (nodeSelector.val() !== nodeID) {
                        return;
                    }
                    groupSelector.val(data.storagegroupID).trigger('change', [true]);
                }
            });
        });
    });
    // Resets the node selector of the selected group is not
    // the selected nodes storage group.
    groupSelector.on('change', function(e, fromScript) {
        var nodeID = nodeSelector.val(),
            groupID = this.value;
        if (fromScript || !nodeID || !groupID) {
            return;
        }
        Pace.ignore(function() {
            $.ajax({
                url: '../management/index.php?node=location&sub=getStoragegroup',
                data: {
                    groupID: groupID
                },
                dataType: 'json',
                type: 'post',
                success: function(data, textStatus, jqXHR) {
                    // A later choice wins over this answer.
                    if (nodeSelector.val() !== nodeID || groupSelector.val() !== groupID) {
                        return;
                    }
                    // The ids of the nodes are numbers. A field value is text.
                    if ($.inArray(nodeID, $.map(data.allnodes, String)) !== -1) {
                        return;
                    }
                    nodeSelector.val('').trigger('change', [true]);
                }
            });
        });
    });

    // ---------------------------------------------------------------
    // HOST ASSOCIATION TAB
    var locationHostsTable = $.registerAssociationTab({
        slug: 'location-host',
        item: 'host',
        sub: 'getHostsList'
    });

    if (Common.search && Common.search.length > 0) {
        locationHostsTable.search(Common.search).draw();
    }
});
